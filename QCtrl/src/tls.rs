
use axum::{
    body::Body,
    extract::{ConnectInfo, Request},
    http::{Method, StatusCode},
    middleware::Next,
    response::{IntoResponse, Response},
    Json, Router,
};
use hyper_util::rt::TokioIo;
use qtls::server::{CertFiles, Resolver};
use std::{net::SocketAddr, path::PathBuf, sync::Arc, time::Duration};
use tokio::{net::TcpListener, sync::{watch, Semaphore}, task::JoinSet};
use tokio_rustls::TlsAcceptor;
use tower::ServiceExt;

const HANDSHAKE_DEADLINE: Duration = Duration::from_secs(10);
const HEADER_DEADLINE: Duration = Duration::from_secs(20);
const DRAIN_DEADLINE: Duration = Duration::from_secs(20);
const RELOAD_EVERY: Duration = Duration::from_secs(60);

pub const CLASSICAL_OK: &[&str] = &["/enroll", "/v1/enroll", "/health", "/v1/info"];

#[derive(Clone, Copy, Debug)]
pub struct ConnMeta {
    pub post_quantum: bool,
    pub tls: bool,
}

pub struct TlsSetup {
    pub bind: SocketAddr,
    pub resolver: Arc<Resolver>,
}

fn env_path(k: &str) -> Option<PathBuf> {
    std::env::var(k).ok().map(|v| v.trim().to_string()).filter(|v| !v.is_empty()).map(PathBuf::from)
}

pub fn setup_from_env() -> Result<Option<TlsSetup>, String> {
    let Some(bind) = std::env::var("QCTRL_TLS_BIND").ok().filter(|v| !v.trim().is_empty()) else { return Ok(None) };
    let bind: SocketAddr = bind.trim().parse().map_err(|e| format!("QCTRL_TLS_BIND: {e}"))?;
    let pq = CertFiles {
        cert: env_path("QCTRL_TLS_CERT").ok_or("QCTRL_TLS_CERT (ML-DSA-87 certificate from `qctrl ca issue`) is required with QCTRL_TLS_BIND")?,
        key: env_path("QCTRL_TLS_KEY").ok_or("QCTRL_TLS_KEY is required with QCTRL_TLS_BIND")?,
    };
    let web = match (env_path("QCTRL_WEB_CERT"), env_path("QCTRL_WEB_KEY")) {
        (Some(cert), Some(key)) => Some(CertFiles { cert, key }),
        (None, None) => None,
        _ => return Err("set both QCTRL_WEB_CERT and QCTRL_WEB_KEY, or neither".into()),
    };
    Ok(Some(TlsSetup { bind, resolver: Arc::new(Resolver::new(pq, web)?) }))
}

fn allow_classical_api() -> bool {
    matches!(std::env::var("QCTRL_ALLOW_CLASSICAL_API").as_deref(), Ok("1") | Ok("true"))
}

pub async fn require_post_quantum(req: Request, next: Next) -> Response {
    let meta = req.extensions().get::<ConnMeta>().copied();
    let path = req.uri().path();
    let ok = match meta {
        None => true,
        Some(m) => m.post_quantum || CLASSICAL_OK.contains(&path) || (req.method() == Method::OPTIONS && path == "/v1/enroll"),
    };
    if ok {
        return next.run(req).await;
    }
    if allow_classical_api() {
        crate::log_action(&format!("classical_api_allowed path={path} (QCTRL_ALLOW_CLASSICAL_API)"));
        return next.run(req).await;
    }
    crate::log_action(&format!("classical_api_refused path={path}"));
    (
        StatusCode::FORBIDDEN,
        Json(serde_json::json!({
            "code": "pq_tls_required",
            "error": "This endpoint requires a post-quantum TLS connection (ML-KEM-1024 with the QCtrl CA). Connect with QNyx or QCore.",
        })),
    )
        .into_response()
}

async fn serve_conn<I>(io: I, peer: SocketAddr, meta: ConnMeta, app: Router, mut stop: watch::Receiver<bool>)
where
    I: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let svc = hyper::service::service_fn(move |mut req: hyper::Request<hyper::body::Incoming>| {
        req.extensions_mut().insert(ConnectInfo(peer));
        req.extensions_mut().insert(meta);
        let app = app.clone();
        async move { app.oneshot(req.map(Body::new)).await }
    });
    let conn = hyper::server::conn::http1::Builder::new()
        .timer(hyper_util::rt::TokioTimer::new())
        .header_read_timeout(HEADER_DEADLINE)
        .keep_alive(true)
        .serve_connection(TokioIo::new(io), svc);
    tokio::pin!(conn);
    tokio::select! {
        _ = conn.as_mut() => {}
        _ = stopped(&mut stop) => {
            conn.as_mut().graceful_shutdown();
            let _ = tokio::time::timeout(DRAIN_DEADLINE, conn).await;
        }
    }
}

async fn stopped(rx: &mut watch::Receiver<bool>) {
    let _ = rx.wait_for(|s| *s).await.map(|_| ());
}

async fn drain(mut set: JoinSet<()>) {
    let _ = tokio::time::timeout(DRAIN_DEADLINE + Duration::from_secs(2), async { while set.join_next().await.is_some() {} }).await;
}

fn max_connections() -> usize {
    crate::env_i64("QCTRL_MAX_CONNECTIONS", 4096).clamp(16, 1_000_000) as usize
}

pub async fn serve_tls(listener: TcpListener, setup: TlsSetup, app: Router, mut stop: watch::Receiver<bool>) {
    let cfg = match qtls::server::server_config(setup.resolver.clone()) {
        Ok(c) => Arc::new(c),
        Err(e) => {
            crate::log_action(&format!("tls_disabled error={e}"));
            return;
        }
    };
    let acceptor = TlsAcceptor::from(cfg);
    let handshakes = Arc::new(Semaphore::new(crate::env_i64("QCTRL_MAX_HANDSHAKES", 256).clamp(8, 65536) as usize));
    let conns = Arc::new(Semaphore::new(max_connections()));
    let resolver = setup.resolver.clone();
    let mut reload = tokio::time::interval(RELOAD_EVERY);
    reload.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut set = JoinSet::new();
    loop {
        tokio::select! {
            _ = stopped(&mut stop) => break,
            _ = reload.tick() => for m in resolver.reload_if_changed() { crate::log_action(&m) },
            Some(_) = set.join_next(), if !set.is_empty() => {}
            r = listener.accept() => {
                let Ok((tcp, peer)) = r else { continue };
                let Ok(conn_permit) = conns.clone().try_acquire_owned() else { continue };
                let Ok(hs_permit) = handshakes.clone().try_acquire_owned() else { continue };
                let _ = tcp.set_nodelay(true);
                let (acceptor, app, stop) = (acceptor.clone(), app.clone(), stop.clone());
                set.spawn(async move {
                    let _conn_permit = conn_permit;
                    let tls = match tokio::time::timeout(HANDSHAKE_DEADLINE, acceptor.accept(tcp)).await {
                        Ok(Ok(s)) => s,
                        _ => return,
                    };
                    drop(hs_permit);
                    let group = tls.get_ref().1.negotiated_key_exchange_group().map(|g| g.name());
                    let meta = ConnMeta { post_quantum: qtls::is_post_quantum(group), tls: true };
                    serve_conn(tls, peer, meta, app, stop).await;
                });
            }
        }
    }
    drain(set).await;
}

pub async fn serve_plain(listener: TcpListener, app: Router, mut stop: watch::Receiver<bool>) {
    let conns = Arc::new(Semaphore::new(max_connections()));
    let mut set = JoinSet::new();
    loop {
        tokio::select! {
            _ = stopped(&mut stop) => break,
            Some(_) = set.join_next(), if !set.is_empty() => {}
            r = listener.accept() => {
                let Ok((tcp, peer)) = r else { continue };
                let Ok(permit) = conns.clone().try_acquire_owned() else { continue };
                let (app, stop) = (app.clone(), stop.clone());
                set.spawn(async move {
                    let _permit = permit;
                    serve_conn(tcp, peer, ConnMeta { post_quantum: true, tls: false }, app, stop).await;
                });
            }
        }
    }
    drain(set).await;
}

pub fn ensure_loopback(addr: &SocketAddr) -> Result<(), String> {
    if addr.ip().is_loopback() {
        Ok(())
    } else {
        Err(format!("plain HTTP may only listen on loopback (got {addr}); use QCTRL_TLS_BIND for the public listener"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::routing::{get, post};

    async fn status(app: &Router, method: Method, path: &str, meta: Option<ConnMeta>) -> StatusCode {
        let mut req = axum::http::Request::builder().method(method).uri(path).body(Body::empty()).unwrap();
        if let Some(m) = meta {
            req.extensions_mut().insert(m);
        }
        app.clone().oneshot(req).await.unwrap().status()
    }

    #[tokio::test]
    async fn classical_connections_reach_only_the_sign_up_routes() {
        let app = Router::new()
            .route("/v1/me", get(|| async { "me" }))
            .route("/v1/boards/x/messages", get(|| async { "m" }))
            .route("/enroll", get(|| async { "page" }))
            .route("/v1/enroll", post(|| async { "ok" }))
            .route("/health", get(|| async { "ok" }))
            .layer(axum::middleware::from_fn(require_post_quantum));
        let browser = Some(ConnMeta { post_quantum: false, tls: true });
        let croslink = Some(ConnMeta { post_quantum: true, tls: true });
        for p in ["/v1/me", "/v1/boards/x/messages"] {
            assert_eq!(status(&app, Method::GET, p, browser).await, StatusCode::FORBIDDEN, "{p}");
            assert_eq!(status(&app, Method::GET, p, croslink).await, StatusCode::OK, "{p}");
        }
        assert_eq!(status(&app, Method::GET, "/enroll", browser).await, StatusCode::OK);
        assert_eq!(status(&app, Method::POST, "/v1/enroll", browser).await, StatusCode::OK);
        assert_eq!(status(&app, Method::GET, "/health", browser).await, StatusCode::OK);
        assert_eq!(status(&app, Method::GET, "/v1/me?x=/enroll", browser).await, StatusCode::FORBIDDEN, "query strings do not open a route");
        assert_eq!(status(&app, Method::GET, "/v1/me", Some(ConnMeta { post_quantum: true, tls: false })).await, StatusCode::OK, "loopback plain HTTP");
    }

    #[test]
    fn plain_http_is_loopback_only() {
        assert!(ensure_loopback(&"127.0.0.1:9001".parse().unwrap()).is_ok());
        assert!(ensure_loopback(&"[::1]:9001".parse().unwrap()).is_ok());
        assert!(ensure_loopback(&"0.0.0.0:9001".parse().unwrap()).is_err());
        assert!(ensure_loopback(&"203.0.113.7:80".parse().unwrap()).is_err());
    }
}
