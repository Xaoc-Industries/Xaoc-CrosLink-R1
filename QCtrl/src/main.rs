use axum::{
    extract::{ConnectInfo, DefaultBodyLimit, Path, Query, State},
    http::{
        header::{AUTHORIZATION, CONTENT_TYPE, RETRY_AFTER},
        HeaderMap, HeaderValue, Method, Request, StatusCode,
    },
    middleware::{self, Next},
    response::{Html, IntoResponse, Response},
    routing::{delete, get, post, put},
    Json, Router,
};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use hmac::{Hmac, Mac};
use ml_dsa::{KeyInit, MlDsa87, Signature, VerifyingKey};
use rand::{rngs::OsRng, RngCore};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sqlx::{
    sqlite::{SqliteConnectOptions, SqliteJournalMode, SqlitePoolOptions, SqliteSynchronous},
    FromRow, Sqlite, SqlitePool, Transaction,
};
use std::{
    fs::OpenOptions,
    io::Write,
    collections::HashMap,
    hash::Hash,
    net::{IpAddr, SocketAddr},
    str::FromStr,
    sync::{atomic::{AtomicU64, Ordering}, Arc, Mutex, MutexGuard},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use tokio::sync::{Notify, OwnedSemaphorePermit, Semaphore};
use tower_http::{cors::{AllowOrigin, CorsLayer}, limit::RequestBodyLimitLayer, timeout::TimeoutLayer, trace::TraceLayer};
use uuid::Uuid;

mod ca;
mod enroll;
mod tls;
use enroll::{enroll, enroll_page, load_enroll_page, EnrollCtx};

type HmacSha256 = Hmac<Sha256>;

fn log_timestamp() -> String {
    let secs = now_secs();
    let days = secs.div_euclid(86400);
    let sod = secs.rem_euclid(86400);
    let z = days + 719468;
    let era = (if z >= 0 { z } else { z - 146096 }).div_euclid(146097);
    let doe = z - era * 146097;
    let yoe = (doe - doe/1460 + doe/36524 - doe/146096) / 365;
    let mut y = yoe + era * 400;
    let doy = doe - (365*yoe + yoe/4 - yoe/100);
    let mp = (5*doy + 2)/153;
    let d = doy - (153*mp+2)/5 + 1;
    let m = mp + if mp < 10 { 3 } else { -9 };
    y += if m <= 2 { 1 } else { 0 };
    format!("{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z", y, m, d, sod/3600, (sod%3600)/60, sod%60)
}

pub(crate) fn log_action(message: &str) {
    let line = format!("{} {}\n", log_timestamp(), message.replace('\n', " "));
    match OpenOptions::new().create(true).append(true).open("/etc/qctrl.log") {
        Ok(mut file) => { let _ = file.write_all(line.as_bytes()); let _ = file.flush(); }
        Err(_) => eprintln!("qctrl-log: {}", line.trim_end()),
    }
}


const MLDSA87_PUBKEY_LEN: usize = 2592;
const MLDSA87_SIGNATURE_LEN: usize = 4627;
const CHALLENGE_TTL_SECS: i64 = 120;
const TOKEN_TTL_SECS: i64 = 12 * 60 * 60;
const TOKEN_MAX_LIFE_SECS: i64 = 7 * 24 * 60 * 60;
const RETENTION_24_HOURS_SECS: i64 = 24 * 60 * 60;
const MAX_OUTSTANDING_CHALLENGES_PER_KEY: i64 = 5;
const MAX_OUTSTANDING_CHALLENGES_GLOBAL: i64 = 5000;
const DEFAULT_MAX_CHALLENGES_PER_API_KEY: i64 = 20;
const DEFAULT_PAGE: i64 = 100;
const MAX_PAGE: i64 = 500;
const MAX_RESPONSE_BODY_BYTES: usize = 4 * 1024 * 1024;
const AUTH_CONTEXT: &[u8] = b"QCtrl/v1/auth";
const MAX_MESSAGE_BYTES: usize = 256 * 1024;
const API_KEY_HEADER: &str = "X-API-Key";
const MAX_CACHE_ENTRIES: usize = 50_000;
const JANITOR_CHUNK: i64 = 500;
const TS_FMT: &str = "'%Y-%m-%d %H:%M:%S'";

struct Cfg {
    max_msgs_per_lane: i64,
    board_idle_secs: i64,
    max_wait_secs: u64,
    max_board_members: i64,
    max_identities_per_key: i64,
    max_challenges_per_api_key: i64,
    rate_per_board: f64,
    rate_base: f64,
    write_bytes_per_board: f64,
}

pub(crate) fn env_i64(k: &str, d: i64) -> i64 { std::env::var(k).ok().and_then(|v| v.parse().ok()).unwrap_or(d) }



struct TtlCache<K, V> { ttl: Duration, map: Mutex<HashMap<K, (V, Instant)>> }
impl<K: Eq + Hash + Clone, V: Clone> TtlCache<K, V> {
    fn new(ttl: Duration) -> Self { Self { ttl, map: Mutex::new(HashMap::new()) } }
    fn lock(&self) -> MutexGuard<'_, HashMap<K, (V, Instant)>> { self.map.lock().unwrap_or_else(|e| e.into_inner()) }
    fn get(&self, k: &K) -> Option<V> {
        if self.ttl.is_zero() { return None; }
        let mut m = self.lock();
        match m.get(k) {
            Some((v, exp)) if *exp > Instant::now() => Some(v.clone()),
            Some(_) => { m.remove(k); None }
            None => None,
        }
    }
    fn put(&self, k: K, v: V) {
        if self.ttl.is_zero() { return; }
        let now = Instant::now();
        let mut m = self.lock();
        if m.len() >= MAX_CACHE_ENTRIES {
            m.retain(|_, (_, e)| *e > now);
            if m.len() >= MAX_CACHE_ENTRIES { m.clear(); }
        }
        m.insert(k, (v, now + self.ttl));
    }
    fn invalidate(&self, pred: impl Fn(&K) -> bool) { self.lock().retain(|k, _| !pred(k)); }
    fn sweep(&self) { let now = Instant::now(); self.lock().retain(|_, (_, e)| *e > now); }
}

#[derive(Clone)]
struct CachedToken { user_id: String, api_key_hash: String, expires_at: i64, max_expires_at: i64 }
impl CachedToken {
    fn needs_refresh(&self, now: i64) -> bool {
        self.expires_at - now < TOKEN_TTL_SECS / 2 && self.expires_at < self.max_expires_at
    }
}

struct Caches {
    api_keys: TtlCache<String, i64>,
    tokens: TtlCache<String, CachedToken>,
    members: TtlCache<(String, String), ()>,
    destroy_epoch: AtomicU64,
}
impl Caches {
    fn new(ttl: Duration) -> Self {
        Self { api_keys: TtlCache::new(ttl), tokens: TtlCache::new(ttl), members: TtlCache::new(ttl), destroy_epoch: AtomicU64::new(0) }
    }
    fn epoch(&self) -> u64 { self.destroy_epoch.load(Ordering::SeqCst) }
    fn forget_board(&self, board_id: &str) {
        self.destroy_epoch.fetch_add(1, Ordering::SeqCst);
        self.members.invalidate(|(b, _)| b == board_id);
    }
    fn sweep(&self) { self.api_keys.sweep(); self.tokens.sweep(); self.members.sweep(); }
}

#[derive(Default)]
struct Notifiers(Mutex<HashMap<String, Arc<Notify>>>);
impl Notifiers {
    fn get(&self, board: &str) -> Arc<Notify> {
        self.0.lock().unwrap_or_else(|e| e.into_inner()).entry(board.to_string()).or_default().clone()
    }
    fn remove(&self, board: &str) { self.0.lock().unwrap_or_else(|e| e.into_inner()).remove(board); }
}

struct KeyLimits { buckets: Mutex<HashMap<String, Bucket>> }
struct Bucket { req: f64, bytes: f64, at: Instant }
impl KeyLimits {
    fn new() -> Self { Self { buckets: Mutex::new(HashMap::new()) } }
    fn take(&self, cfg: &Cfg, key_hash: &str, boards: i64, bytes: usize) -> bool {
        let boards = boards.max(1) as f64;
        let req_rate = cfg.rate_base + cfg.rate_per_board * boards;
        let byte_rate = cfg.write_bytes_per_board * boards;
        let (req_cap, byte_cap) = (req_rate * 10.0, byte_rate * 8.0);
        let now = Instant::now();
        let mut m = self.buckets.lock().unwrap_or_else(|e| e.into_inner());
        if m.len() > 100_000 {
            m.retain(|_, b| now.duration_since(b.at) < Duration::from_secs(60));
        }
        let b = m.entry(key_hash.to_string()).or_insert(Bucket { req: req_cap, bytes: byte_cap, at: now });
        let dt = now.duration_since(b.at).as_secs_f64();
        b.at = now;
        b.req = (b.req + dt * req_rate).min(req_cap);
        b.bytes = (b.bytes + dt * byte_rate).min(byte_cap);
        if bytes == 0 {
            if b.req < 1.0 { return false; }
            b.req -= 1.0;
            true
        } else {
            if b.bytes < bytes as f64 { return false; }
            b.bytes -= bytes as f64;
            true
        }
    }
}

#[derive(Clone)]
struct AppState {
    db: SqlitePool,
    wdb: SqlitePool,
    api_keys_db: SqlitePool,
    cfg: Arc<Cfg>,
    notify: Arc<Notifiers>,
    caches: Arc<Caches>,
    limits: Arc<KeyLimits>,
    enroll: Option<Arc<EnrollCtx>>,
}

#[derive(Debug)]
enum ApiError { BadRequest(&'static str), Unauthorized, TokenInvalid, Forbidden, NotFound, Conflict(&'static str), TooMany(&'static str), Busy, Disabled, Internal }
impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let (status, code, message) = match self {
            Self::BadRequest(m) => (StatusCode::BAD_REQUEST, "bad_request", m),
            Self::Unauthorized => (StatusCode::UNAUTHORIZED, "auth_failed", "authentication failed or challenge invalid"),
            Self::TokenInvalid => (StatusCode::UNAUTHORIZED, "token_invalid", "access token missing, invalid or expired"),
            Self::Forbidden => (StatusCode::FORBIDDEN, "forbidden", "access forbidden or invalid API key"),
            Self::NotFound => (StatusCode::NOT_FOUND, "not_found", "not found"),
            Self::Conflict(m) => (StatusCode::CONFLICT, "conflict", m),
            Self::TooMany(m) => (StatusCode::TOO_MANY_REQUESTS, "rate_limited", m),
            Self::Busy => (StatusCode::SERVICE_UNAVAILABLE, "busy", "server busy, retry shortly"),
            Self::Disabled => (StatusCode::SERVICE_UNAVAILABLE, "disabled", "enrollment is not available"),
            Self::Internal => (StatusCode::INTERNAL_SERVER_ERROR, "internal", "internal server error"),
        };
        let mut resp = (status, Json(serde_json::json!({"error": message, "code": code}))).into_response();
        if status == StatusCode::SERVICE_UNAVAILABLE { resp.headers_mut().insert(RETRY_AFTER, HeaderValue::from_static("1")); }
        resp
    }
}
impl From<sqlx::Error> for ApiError {
    fn from(e: sqlx::Error) -> Self {
        match &e {
            sqlx::Error::PoolTimedOut => { eprintln!("db: pool acquire timed out"); ApiError::Busy }
            sqlx::Error::Database(d) if matches!(d.code().as_deref(), Some("5" | "6" | "261" | "517")) => {
                eprintln!("db: busy/locked: {e}"); ApiError::Busy
            }
            _ => { eprintln!("db error: {e}"); ApiError::Internal }
        }
    }
}
fn internal<E: std::fmt::Display>(e: E) -> ApiError { eprintln!("internal error: {e}"); ApiError::Internal }

async fn require_api_key(
    State(s): State<AppState>,
    req: Request<axum::body::Body>,
    next: Next,
) -> Result<Response, ApiError> {
    let api_key = req
        .headers()
        .get(API_KEY_HEADER)
        .and_then(|v| v.to_str().ok())
        .map(|s| s.trim())
        .filter(|s| !s.is_empty());
    let api_key = match api_key {
        Some(key) => key,
        None => {
            log_action(&format!("request method={} path={} status=403 reason=missing_api_key", req.method(), req.uri().path()));
            return Err(ApiError::Forbidden);
        }
    };

    let key_hash = hash_token(api_key);

    let boards = match s.caches.api_keys.get(&key_hash) {
        Some(b) => b,
        None => {
            let valid: Option<(i64,)> = sqlx::query_as(
                "SELECT max_boards FROM api_keys WHERE key_hash = ? AND is_active = 1 AND (expires_at IS NULL OR expires_at > ?)",
            )
            .bind(&key_hash)
            .bind(now_secs())
            .fetch_optional(&s.api_keys_db)
            .await?;
            let Some((b,)) = valid else {
                log_action(&format!("request method={} path={} status=403 reason=invalid_api_key", req.method(), req.uri().path()));
                return Err(ApiError::Forbidden);
            };
            s.caches.api_keys.put(key_hash.clone(), b);
            b
        }
    };
    if !s.limits.take(&s.cfg, &key_hash, boards, 0) {
        log_action(&format!("request method={} path={} status=429 reason=key_rate_limited key_hash_prefix={}", req.method(), req.uri().path(), &key_hash[..8]));
        return Err(ApiError::TooMany("request rate limit for this API key exceeded"));
    }

    let method = req.method().to_string();
    let path = req.uri().path().to_string();
    let response = next.run(req).await;
    log_action(&format!("request method={} path={} status={}", method, path, response.status().as_u16()));
    Ok(response)
}

#[derive(Deserialize)]
struct ChallengeRequest { pubkey: String, purpose: String }
#[derive(Serialize)]
struct ChallengeResponse { challenge_id: String, nonce: String, expires_in: i64 }
#[derive(Deserialize)]
struct RegisterRequest { pubkey: String, code: String, challenge_id: String, signature: String }
#[derive(Serialize)]
struct RegisterResponse { user_id: Uuid, access_token: String, identity_fingerprint: String, expires_in: i64 }
#[derive(Deserialize)]
struct LoginRequest { pubkey: String, challenge_id: String, signature: String }
#[derive(Serialize)]
struct LoginResponse { user_id: Uuid, access_token: String, expires_in: i64 }
#[derive(Deserialize)]
struct JoinRequest { code: String }
#[derive(Serialize, Clone)]
struct PeerInfo { user_id: String, identity_public_key: String, identity_fingerprint: String }
#[derive(Serialize, Clone)]
struct JoinResponse { status: &'static str, board_id: String, peers: Vec<PeerInfo> }
#[derive(Serialize)]
struct BoardSummary { board_id: String, peer: PeerInfo, created_at: String, last_message_id: Option<i64> }


#[derive(Deserialize)]
struct PutMessageRequest { body: String, client_id: Option<String> }
#[derive(Deserialize)]
struct ReadQuery { after: Option<String>, limit: Option<i64>, wait: Option<u64>, peer_only: Option<String> }
#[derive(Serialize, FromRow)]
struct Message { id: i64, board_id: String, lane: String, sender_user_id: String, body: String, created_at: String, ts: i64 }
#[derive(Serialize)]
struct MessageAck { id: i64, board_id: String, lane: String, created_at: String, ts: i64 }
#[derive(FromRow)]
struct ChallengeRow { id: String, pubkey_hash: String, purpose: String, nonce: Vec<u8>, expires_at: i64, consumed_at: Option<i64> }

fn sqlite_opts(url: &str, sync_full: bool, writer: bool) -> Result<SqliteConnectOptions, sqlx::Error> {
    Ok(SqliteConnectOptions::from_str(url)?
        .create_if_missing(true)
        .foreign_keys(true)
        .journal_mode(SqliteJournalMode::Wal)
        .synchronous(if sync_full { SqliteSynchronous::Full } else { SqliteSynchronous::Normal })
        .busy_timeout(Duration::from_secs(5))
        .pragma("temp_store", "MEMORY")
        .pragma("cache_size", if writer { "-32768" } else { "-8192" })
        .pragma("mmap_size", "268435456")
        .pragma("journal_size_limit", "67108864"))
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.first().map(String::as_str) == Some("ca") {
        if let Err(e) = ca::run(&args[1..]) {
            eprintln!("{e}");
            std::process::exit(2);
        }
        return Ok(());
    }
    tokio::runtime::Builder::new_multi_thread().enable_all().build()?.block_on(serve())
}

async fn serve() -> Result<(), Box<dyn std::error::Error>> {
    let sync_full = matches!(std::env::var("QCTRL_SYNC_FULL").as_deref(), Ok("1") | Ok("true"));
    let db_url = std::env::var("QCTRL_DATABASE_URL").unwrap_or_else(|_| "sqlite://qctrl.db".into());

    let wdb = SqlitePoolOptions::new()
        .max_connections(1).min_connections(1)
        .acquire_timeout(Duration::from_secs(5))
        .idle_timeout(None).max_lifetime(None)
        .test_before_acquire(false)
        .connect_with(sqlite_opts(&db_url, sync_full, true)?).await?;
    init_db(&wdb).await?;

    let read_conns = env_i64("QCTRL_READ_CONNECTIONS", 8).clamp(1, 64) as u32;
    let db = SqlitePoolOptions::new()
        .max_connections(read_conns)
        .acquire_timeout(Duration::from_secs(5))
        .test_before_acquire(false)
        .connect_with(sqlite_opts(&db_url, sync_full, false)?).await?;

    let api_keys_db_url = std::env::var("QCTRL_API_KEYS_DATABASE_URL").unwrap_or_else(|_| "sqlite://api_keys.db".into());
    let api_keys_db = SqlitePoolOptions::new()
        .max_connections(4)
        .acquire_timeout(Duration::from_secs(5))
        .test_before_acquire(false)
        .connect_with(sqlite_opts(&api_keys_db_url, sync_full, false)?).await?;
    init_api_keys_db(&api_keys_db).await?;

    let cfg = Arc::new(Cfg {
        max_msgs_per_lane: env_i64("QCTRL_MAX_MESSAGES_PER_LANE", 2000),
        board_idle_secs: env_i64("QCTRL_BOARD_IDLE_SECS", 7 * 24 * 3600),
        max_wait_secs: env_i64("QCTRL_MAX_WAIT_SECS", 15).clamp(0, 18) as u64,
        max_board_members: 2,
        max_identities_per_key: env_i64("QCTRL_MAX_IDENTITIES_PER_KEY", 50).clamp(1, 10_000),
        max_challenges_per_api_key: env_i64("QCTRL_MAX_CHALLENGES_PER_API_KEY", DEFAULT_MAX_CHALLENGES_PER_API_KEY).clamp(5, 1000),
        rate_base: env_i64("QCTRL_RATE_BASE_RPS", 20).clamp(1, 10_000) as f64,
        rate_per_board: env_i64("QCTRL_RATE_PER_BOARD_RPS", 15).clamp(1, 10_000) as f64,
        write_bytes_per_board: env_i64("QCTRL_WRITE_BYTES_PER_BOARD_PER_SEC", 256 * 1024).clamp(16 * 1024, 64 * 1024 * 1024) as f64,
    });
    if std::env::var("QCTRL_MAX_BOARD_MEMBERS").map_or(false, |v| v.trim() != "2") {
        log_action("config_ignored QCTRL_MAX_BOARD_MEMBERS (boards are fixed at 2 members)");
    }
    let cache_ttl = Duration::from_secs(env_i64("QCTRL_AUTH_CACHE_SECS", 10).clamp(0, 300) as u64);

    let state = AppState {
        db: db.clone(), wdb: wdb.clone(), api_keys_db: api_keys_db.clone(), cfg,
        notify: Arc::new(Notifiers::default()), caches: Arc::new(Caches::new(cache_ttl)), limits: Arc::new(KeyLimits::new()),
        enroll: EnrollCtx::from_env().map(Arc::new),
    };
    load_enroll_page();
    tokio::spawn(janitor(state.clone()));

    let protected_routes = Router::new()
        .route("/v1/me", get(me))
        .route("/v1/challenge", post(issue_challenge))
        .route("/v1/register", put(register))
        .route("/v1/login", put(login))
        .route("/v1/join", put(join))
        .route("/v1/boards", get(list_boards))
        .route("/v1/boards/{board_id}", delete(delete_board))
        .route("/v1/boards/{board_id}/{lane}", get(read_messages).put(write_message))
        .layer(middleware::from_fn_with_state(state.clone(), require_api_key));

    let cors_origins: Vec<HeaderValue> = std::env::var("QCTRL_ENROLL_ALLOWED_ORIGINS")
        .unwrap_or_else(|_| "https://xaocindustries.com,https://www.xaocindustries.com".into())
        .split(',').map(str::trim).filter(|o| !o.is_empty() && *o != "*")
        .filter_map(|o| HeaderValue::from_str(o.trim_end_matches('/')).ok()).collect();
    let enroll_routes = Router::new()
        .route("/v1/enroll", post(enroll))
        .layer(CorsLayer::new()
            .allow_origin(AllowOrigin::list(cors_origins))
            .allow_methods([Method::POST])
            .allow_headers([CONTENT_TYPE])
            .max_age(Duration::from_secs(86400)));

    let app = Router::new()
        .route("/health", get(health))
        .route("/enroll", get(enroll_page))
        .route("/v1/info", get(info))
        .merge(enroll_routes)
        .merge(protected_routes)
        .layer(DefaultBodyLimit::max(300 * 1024))
        .layer(RequestBodyLimitLayer::new(300 * 1024))
        .layer(TimeoutLayer::with_status_code(StatusCode::REQUEST_TIMEOUT, Duration::from_secs(20)))
        .layer(middleware::from_fn(tls::require_post_quantum))
        .layer(TraceLayer::new_for_http())
        .with_state(state);

    let tls_setup = tls::setup_from_env()?;
    let plain_bind = match (std::env::var("QCTRL_BIND").ok().filter(|v| !v.trim().is_empty()), tls_setup.is_some()) {
        (Some(b), _) => Some(b),
        (None, false) => Some("127.0.0.1:9001".to_string()),
        (None, true) => None,
    };
    if matches!(std::env::var("QCTRL_TRUST_PROXY").as_deref(), Ok("1") | Ok("true")) && tls_setup.is_some() {
        log_action("config_warning QCTRL_TRUST_PROXY is set but QCtrl terminates TLS itself; X-Forwarded-For can be forged by clients. Unset it.");
    }
    let (stop_tx, stop_rx) = tokio::sync::watch::channel(false);
    let mut servers = tokio::task::JoinSet::new();
    if let Some(b) = plain_bind {
        let addr: SocketAddr = b.trim().parse()?;
        tls::ensure_loopback(&addr)?;
        let listener = tokio::net::TcpListener::bind(addr).await?;
        log_action(&format!("startup plain_http bind={addr}"));
        eprintln!("QCtrl plain HTTP (loopback) on {addr}");
        servers.spawn(tls::serve_plain(listener, app.clone(), stop_rx.clone()));
    }
    if let Some(setup) = tls_setup {
        let listener = tokio::net::TcpListener::bind(setup.bind).await?;
        log_action(&format!("startup tls bind={} browsers={} groups=MLKEM1024,X25519MLKEM768,X25519,secp256r1 api=ML-KEM-1024-only{}",
            setup.bind, if setup.resolver.has_web() { "yes" } else { "no (QCTRL_WEB_CERT unset: the sign-up page is unreachable from browsers)" },
            if matches!(std::env::var("QCTRL_ALLOW_CLASSICAL_API").as_deref(), Ok("1") | Ok("true")) { " WARNING=QCTRL_ALLOW_CLASSICAL_API" } else { "" }));
        eprintln!("QCtrl TLS on {}", setup.bind);
        servers.spawn(tls::serve_tls(listener, setup, app.clone(), stop_rx.clone()));
    }
    shutdown_signal().await;
    let _ = stop_tx.send(true);
    while servers.join_next().await.is_some() {}

    let _ = sqlx::query("PRAGMA wal_checkpoint(TRUNCATE)").execute(&wdb).await;
    wdb.close().await;
    db.close().await;
    api_keys_db.close().await;
    Ok(())
}

async fn shutdown_signal() {
    let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).ok();
    tokio::select! {
        _ = tokio::signal::ctrl_c() => {}
        _ = async { match term.as_mut() { Some(t) => { t.recv().await; } None => std::future::pending::<()>().await } } => {}
    }
}

async fn janitor(s: AppState) {
    let mut tick = tokio::time::interval(Duration::from_secs(120));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tick.tick().await;
        s.caches.sweep();
        if let Err(e) = janitor_pass(&s).await { log_action(&format!("janitor_error error={e}")); }
    }
}

async fn janitor_pass(s: &AppState) -> Result<(), sqlx::Error> {
    let now = now_secs();
    let c = &s.cfg;

    let sql = format!("DELETE FROM messages WHERE id IN (SELECT id FROM messages WHERE created_at < strftime({TS_FMT}, ?, 'unixepoch') LIMIT ?)");
    loop {
        let r = sqlx::query(&sql).bind(now - RETENTION_24_HOURS_SECS).bind(JANITOR_CHUNK).execute(&s.wdb).await?;
        if (r.rows_affected() as i64) < JANITOR_CHUNK { break; }
    }

    let over: Vec<(String, String)> = sqlx::query_as("SELECT board_id, lane FROM messages GROUP BY board_id, lane HAVING COUNT(*) > ?")
        .bind(c.max_msgs_per_lane).fetch_all(&s.db).await?;
    for (board_id, lane) in over {
        sqlx::query("DELETE FROM messages WHERE board_id=? AND lane=? AND id <= (SELECT id FROM messages WHERE board_id=? AND lane=? ORDER BY id DESC LIMIT 1 OFFSET ?)")
            .bind(&board_id).bind(&lane).bind(&board_id).bind(&lane).bind(c.max_msgs_per_lane)
            .execute(&s.wdb).await?;
    }

    sqlx::query("DELETE FROM access_tokens WHERE expires_at <= ?").bind(now).execute(&s.wdb).await?;
    sqlx::query("DELETE FROM auth_challenges WHERE expires_at <= ? OR consumed_at IS NOT NULL").bind(now).execute(&s.wdb).await?;

    let idle_sql = format!(
        "SELECT b.id FROM boards b WHERE b.created_at < strftime({TS_FMT}, ?, 'unixepoch') \
         AND NOT EXISTS (SELECT 1 FROM messages m WHERE m.board_id=b.id AND m.created_at >= strftime({TS_FMT}, ?, 'unixepoch'))");
    let cutoff = now - c.board_idle_secs;
    let idle: Vec<(String,)> = sqlx::query_as(&idle_sql).bind(cutoff).bind(cutoff).fetch_all(&s.db).await?;
    for (id,) in idle {
        sqlx::query("DELETE FROM boards WHERE id=?").bind(&id).execute(&s.wdb).await?;
        s.notify.get(&id).notify_waiters();
        s.notify.remove(&id);
        s.caches.forget_board(&id);
    }
    Ok(())
}

async fn init_db(db: &SqlitePool) -> Result<(), sqlx::Error> {
    let tables = [
        "CREATE TABLE IF NOT EXISTS users (id TEXT PRIMARY KEY, identity_public_key BLOB NOT NULL UNIQUE, pubkey_hash TEXT NOT NULL UNIQUE, max_rooms INTEGER NOT NULL DEFAULT 5, created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP)",
        "CREATE TABLE IF NOT EXISTS access_tokens (token_hash TEXT PRIMARY KEY, user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE, created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP, expires_at INTEGER NOT NULL DEFAULT 0)",
        "CREATE TABLE IF NOT EXISTS boards (id TEXT PRIMARY KEY, api_key_hash TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP)",
        "CREATE TABLE IF NOT EXISTS api_key_boards (api_key_hash TEXT NOT NULL, board_id TEXT NOT NULL REFERENCES boards(id) ON DELETE CASCADE, created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP, PRIMARY KEY(api_key_hash, board_id))",
        "CREATE TABLE IF NOT EXISTS board_members (board_id TEXT NOT NULL REFERENCES boards(id) ON DELETE CASCADE, user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE, role TEXT NOT NULL DEFAULT 'member', created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP, PRIMARY KEY(board_id, user_id))",
        "CREATE TABLE IF NOT EXISTS messages (id INTEGER PRIMARY KEY AUTOINCREMENT, board_id TEXT NOT NULL REFERENCES boards(id) ON DELETE CASCADE, lane TEXT NOT NULL CHECK(lane IN ('messages','auth')), sender_user_id TEXT NOT NULL REFERENCES users(id), body TEXT NOT NULL, created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP, client_id TEXT)",
        "CREATE TABLE IF NOT EXISTS auth_challenges (id TEXT PRIMARY KEY, pubkey_hash TEXT NOT NULL, purpose TEXT NOT NULL CHECK(purpose IN ('register','login')), nonce BLOB NOT NULL, expires_at INTEGER NOT NULL, consumed_at INTEGER)",
    ];
    for stmt in tables { sqlx::query(stmt).execute(db).await?; }

    let has_board_key: (i64,) = sqlx::query_as("SELECT COUNT(*) FROM pragma_table_info('boards') WHERE name='api_key_hash'").fetch_one(db).await?;
    if has_board_key.0 == 0 {
        sqlx::query("ALTER TABLE boards ADD COLUMN api_key_hash TEXT NOT NULL DEFAULT ''").execute(db).await?;
    }

    for (table, col_ddl) in [
        ("users", "api_key_hash TEXT NOT NULL DEFAULT ''"),
        ("access_tokens", "api_key_hash TEXT NOT NULL DEFAULT ''"),
    ] {
        let has_col: (i64,) = sqlx::query_as(&format!("SELECT COUNT(*) FROM pragma_table_info('{table}') WHERE name='api_key_hash'")).fetch_one(db).await?;
        if has_col.0 == 0 { sqlx::query(&format!("ALTER TABLE {table} ADD COLUMN {col_ddl}")).execute(db).await?; }
    }

    let has_ch_key: (i64,) = sqlx::query_as("SELECT COUNT(*) FROM pragma_table_info('auth_challenges') WHERE name='api_key_hash'").fetch_one(db).await?;
    if has_ch_key.0 == 0 { sqlx::query("ALTER TABLE auth_challenges ADD COLUMN api_key_hash TEXT NOT NULL DEFAULT ''").execute(db).await?; }

    let has: (i64,) = sqlx::query_as("SELECT COUNT(*) FROM pragma_table_info('messages') WHERE name='client_id'").fetch_one(db).await?;
    if has.0 == 0 { sqlx::query("ALTER TABLE messages ADD COLUMN client_id TEXT").execute(db).await?; }

    let indexes = [
        "CREATE INDEX IF NOT EXISTS idx_messages_board_lane ON messages(board_id,lane,id)",
        "CREATE INDEX IF NOT EXISTS idx_messages_created_at ON messages(created_at)",
        "CREATE UNIQUE INDEX IF NOT EXISTS idx_messages_client_id ON messages(board_id,lane,sender_user_id,client_id) WHERE client_id IS NOT NULL",
        "CREATE INDEX IF NOT EXISTS idx_challenges_pubkey_expiry ON auth_challenges(pubkey_hash,expires_at)",
        "CREATE INDEX IF NOT EXISTS idx_challenges_expiry ON auth_challenges(expires_at)",
        "CREATE INDEX IF NOT EXISTS idx_challenges_api_key ON auth_challenges(api_key_hash,expires_at)",
        "CREATE INDEX IF NOT EXISTS idx_tokens_expiry ON access_tokens(expires_at)",
        "CREATE INDEX IF NOT EXISTS idx_board_members_user ON board_members(user_id)",
        "CREATE INDEX IF NOT EXISTS idx_boards_api_key ON boards(api_key_hash)",
        "CREATE INDEX IF NOT EXISTS idx_users_api_key ON users(api_key_hash)",
    ];
    for stmt in indexes { sqlx::query(stmt).execute(db).await?; }
    Ok(())
}

async fn init_api_keys_db(db: &SqlitePool) -> Result<(), sqlx::Error> {
    let ddl = [
        "CREATE TABLE IF NOT EXISTS api_keys (
            key_hash TEXT PRIMARY KEY,
            name TEXT NOT NULL,
            is_active INTEGER NOT NULL DEFAULT 1,
            max_boards INTEGER NOT NULL DEFAULT 5 CHECK(max_boards BETWEEN 0 AND 65535),
            created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
            expires_at INTEGER
        )",
        "CREATE INDEX IF NOT EXISTS idx_api_keys_active ON api_keys(is_active, expires_at)",
        "CREATE TABLE IF NOT EXISTS enrollments (
            email_canon TEXT PRIMARY KEY,
            email TEXT NOT NULL,
            key_hash TEXT NOT NULL,
            status TEXT NOT NULL CHECK(status IN ('pending','active')),
            created_at INTEGER NOT NULL,
            updated_at INTEGER NOT NULL
        )",
        "CREATE UNIQUE INDEX IF NOT EXISTS idx_enrollments_key_hash ON enrollments(key_hash)",
        "CREATE TABLE IF NOT EXISTS contacts (
            email_canon TEXT PRIMARY KEY,
            email TEXT NOT NULL,
            key_hash TEXT NOT NULL,
            source TEXT NOT NULL DEFAULT '',
            notice TEXT NOT NULL DEFAULT '',
            created_at INTEGER NOT NULL,
            unsubscribed_at INTEGER
        )",
    ];
    for stmt in ddl { sqlx::query(stmt).execute(db).await?; }
    let has_max_boards: (i64,) = sqlx::query_as("SELECT COUNT(*) FROM pragma_table_info('api_keys') WHERE name='max_boards'").fetch_one(db).await?;
    if has_max_boards.0 == 0 {
        sqlx::query("ALTER TABLE api_keys ADD COLUMN max_boards INTEGER NOT NULL DEFAULT 5 CHECK(max_boards BETWEEN 0 AND 65535)").execute(db).await?;
    }
    Ok(())
}

fn now_secs() -> i64 { SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0) }
fn hash_token(token: &str) -> String { hex::encode(Sha256::digest(token.as_bytes())) }

fn derive_board_id(code: &str) -> String {
    let mut mac = HmacSha256::new_from_slice(b"qctrl-deterministic-room-v1:").expect("HMAC can take key of any size");
    mac.update(code.as_bytes());
    let result = mac.finalize().into_bytes();
    Uuid::from_slice(&result[..16]).expect("16 bytes produces a valid UUID").to_string()
}

fn hash_pubkey(pk: &[u8]) -> String { hex::encode(Sha256::digest(pk)) }
fn new_token() -> String { let mut b=[0u8;32]; OsRng.fill_bytes(&mut b); hex::encode(b) }
fn peer_info(user_id: String, pubkey: &[u8]) -> PeerInfo { PeerInfo { user_id, identity_public_key: B64.encode(pubkey), identity_fingerprint: hash_pubkey(pubkey) } }

fn bearer_token_hash(headers: &HeaderMap) -> Result<String, ApiError> {
    let value = headers.get(AUTHORIZATION).and_then(|v| v.to_str().ok()).ok_or(ApiError::TokenInvalid)?;
    let token = value.strip_prefix("Bearer ").ok_or(ApiError::TokenInvalid)?;
    if token.len() != 64 || !token.bytes().all(|b| b.is_ascii_hexdigit()) { return Err(ApiError::TokenInvalid); }
    Ok(hash_token(token))
}

fn request_key_hash(headers: &HeaderMap) -> Result<String, ApiError> {
    let k = headers.get(API_KEY_HEADER).and_then(|v| v.to_str().ok()).map(str::trim)
        .filter(|v| !v.is_empty()).ok_or(ApiError::Unauthorized)?;
    Ok(hash_token(k))
}

async fn resolve_user(s: &AppState, headers: &HeaderMap) -> Result<String, ApiError> {
    let th = bearer_token_hash(headers)?;
    let kh = request_key_hash(headers).map_err(|_| ApiError::TokenInvalid)?;
    let now = now_secs();

    if let Some(c) = s.caches.tokens.get(&th) {
        if c.api_key_hash != kh { return Err(ApiError::TokenInvalid); }
        if c.expires_at > now && !c.needs_refresh(now) { return Ok(c.user_id); }
    }

    let row: Option<(String, i64, i64, String)> = sqlx::query_as(
        "SELECT user_id, expires_at, CAST(strftime('%s',created_at) AS INTEGER), api_key_hash FROM access_tokens WHERE token_hash=? AND expires_at > ?")
        .bind(&th).bind(now).fetch_optional(&s.db).await?;
    let (user_id, expires_at, created, token_key_hash) = row.ok_or(ApiError::TokenInvalid)?;
    if token_key_hash != kh {
        log_action(&format!("token_key_mismatch user_id={} supplied_key_hash_prefix={}", user_id, &kh[..8]));
        return Err(ApiError::TokenInvalid);
    }
    let entry = CachedToken { user_id: user_id.clone(), api_key_hash: kh.clone(), expires_at, max_expires_at: created + TOKEN_MAX_LIFE_SECS };
    let refresh = entry.needs_refresh(now);
    let max_expires_at = entry.max_expires_at;
    s.caches.tokens.put(th.clone(), entry);

    if refresh {
        let new_exp = (now + TOKEN_TTL_SECS).min(max_expires_at);
        let s2 = s.clone();
        let uid = user_id.clone();
        tokio::spawn(async move {
            let r = sqlx::query("UPDATE access_tokens SET expires_at=? WHERE token_hash=? AND expires_at<?")
                .bind(new_exp).bind(&th).bind(new_exp).execute(&s2.wdb).await;
            if r.is_ok() {
                s2.caches.tokens.put(th, CachedToken { user_id: uid, api_key_hash: kh, expires_at: new_exp, max_expires_at });
            }
        });
    }
    Ok(user_id)
}

fn parse_pubkey(pubkey_b64: &str) -> Result<Vec<u8>, ApiError> {
    if pubkey_b64.len() > 4096 { return Err(ApiError::BadRequest("pubkey too large")); }
    let pk = B64.decode(pubkey_b64.trim()).map_err(|_| ApiError::BadRequest("pubkey must be standard base64"))?;
    if pk.len() != MLDSA87_PUBKEY_LEN { return Err(ApiError::BadRequest("pubkey must decode to 2592 bytes (ML-DSA-87)")); }
    Ok(pk)
}

fn auth_message(purpose: &str, pubkey_hash: &str, challenge_id: &str, nonce: &[u8]) -> Vec<u8> {
    format!("QCtrl/v1/mldsa-auth\n{purpose}\n{pubkey_hash}\n{challenge_id}\n{}", B64.encode(nonce)).into_bytes()
}

fn verify_signature(pubkey: &[u8], signature_b64: &str, message: &[u8]) -> Result<(), ApiError> {
    if pubkey.len() != MLDSA87_PUBKEY_LEN || signature_b64.len() > 8192 { return Err(ApiError::Unauthorized); }
    let sig_bytes = B64.decode(signature_b64).map_err(|_| ApiError::Unauthorized)?;
    if sig_bytes.len() != MLDSA87_SIGNATURE_LEN { return Err(ApiError::Unauthorized); }
    let vk = VerifyingKey::<MlDsa87>::new_from_slice(pubkey).map_err(|_| ApiError::Unauthorized)?;
    let sig = Signature::<MlDsa87>::try_from(sig_bytes.as_slice()).map_err(|_| ApiError::Unauthorized)?;
    if vk.verify_with_context(message, AUTH_CONTEXT, &sig) { Ok(()) } else { Err(ApiError::Unauthorized) }
}

async fn get_challenge(db: &SqlitePool, id: &str, pubkey_hash: &str, purpose: &str) -> Result<ChallengeRow, ApiError> {
    let row: Option<ChallengeRow> = sqlx::query_as("SELECT id, pubkey_hash, purpose, nonce, expires_at, consumed_at FROM auth_challenges WHERE id=?")
        .bind(id).fetch_optional(db).await?;
    let row = row.ok_or(ApiError::Unauthorized)?;
    if row.pubkey_hash != pubkey_hash || row.purpose != purpose || row.expires_at <= now_secs() || row.consumed_at.is_some() { return Err(ApiError::Unauthorized); }
    Ok(row)
}

async fn consume_challenge(tx: &mut Transaction<'_, Sqlite>, id: &str) -> Result<(), ApiError> {
    let now = now_secs();
    let result = sqlx::query("UPDATE auth_challenges SET consumed_at=? WHERE id=? AND consumed_at IS NULL AND expires_at>?")
        .bind(now).bind(id).bind(now).execute(&mut **tx).await?;
    if result.rows_affected() != 1 { return Err(ApiError::Unauthorized); }
    Ok(())
}

async fn issue_challenge(State(s): State<AppState>, headers: HeaderMap, Json(req): Json<ChallengeRequest>) -> Result<(StatusCode, Json<ChallengeResponse>), ApiError> {
    let pk = parse_pubkey(&req.pubkey)?;
    let pk_hash = hash_pubkey(&pk);
    if req.purpose != "register" && req.purpose != "login" { return Err(ApiError::BadRequest("purpose must be register or login")); }
    let now = now_secs();
    let active: (i64,) = sqlx::query_as("SELECT COUNT(*) FROM auth_challenges WHERE pubkey_hash=? AND consumed_at IS NULL AND expires_at>?").bind(&pk_hash).bind(now).fetch_one(&s.db).await?;
    if active.0 >= MAX_OUTSTANDING_CHALLENGES_PER_KEY { return Err(ApiError::TooMany("too many outstanding challenges for this key")); }
    let kh = request_key_hash(&headers)?;
    let per_key: (i64,) = sqlx::query_as("SELECT COUNT(*) FROM auth_challenges WHERE api_key_hash=? AND consumed_at IS NULL AND expires_at>?").bind(&kh).bind(now).fetch_one(&s.db).await?;
    if per_key.0 >= s.cfg.max_challenges_per_api_key {
        log_action(&format!("challenge_limit_reached key_hash_prefix={} open={}", &kh[..8], per_key.0));
        return Err(ApiError::TooMany("too many outstanding challenges for this API key"));
    }
    let global: (i64,) = sqlx::query_as("SELECT COUNT(*) FROM auth_challenges WHERE consumed_at IS NULL AND expires_at>?").bind(now).fetch_one(&s.db).await?;
    if global.0 >= MAX_OUTSTANDING_CHALLENGES_GLOBAL { return Err(ApiError::TooMany("server is busy, retry shortly")); }
    let id = Uuid::new_v4().to_string(); let mut nonce = [0u8; 32]; OsRng.fill_bytes(&mut nonce);
    sqlx::query("INSERT INTO auth_challenges(id, pubkey_hash, purpose, nonce, expires_at, api_key_hash) VALUES(?,?,?,?,?,?)")
        .bind(&id).bind(&pk_hash).bind(&req.purpose).bind(nonce.as_slice()).bind(now + CHALLENGE_TTL_SECS).bind(&kh).execute(&s.wdb).await?;
    Ok((StatusCode::CREATED, Json(ChallengeResponse { challenge_id: id, nonce: B64.encode(nonce), expires_in: CHALLENGE_TTL_SECS })))
}

async fn register(State(s): State<AppState>, headers: HeaderMap, Json(req): Json<RegisterRequest>) -> Result<(StatusCode, Json<RegisterResponse>), ApiError> {
    let kh = request_key_hash(&headers)?;
    let code = req.code.trim();
    if code.len() != 32 || !code.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(ApiError::BadRequest("registration code must be a 128-bit hex string (32 characters)"));
    }
    let public_key = parse_pubkey(&req.pubkey)?;
    let pk_hash = hash_pubkey(&public_key);
    let challenge = get_challenge(&s.db, &req.challenge_id, &pk_hash, "register").await?;
    let message = auth_message("register", &pk_hash, &challenge.id, &challenge.nonce);
    verify_signature(&public_key, &req.signature, &message)?;

    let id = Uuid::new_v4(); let token = new_token(); let now = now_secs();
    let mut tx = s.wdb.begin().await?;
    consume_challenge(&mut tx, &challenge.id).await?;

    let ident_count: (i64,) = sqlx::query_as("SELECT COUNT(*) FROM users WHERE api_key_hash=?").bind(&kh).fetch_one(&mut *tx).await?;
    if ident_count.0 >= s.cfg.max_identities_per_key {
        log_action(&format!("identity_limit_reached key_hash_prefix={} current={}", &kh[..8], ident_count.0));
        return Err(ApiError::TooMany("identity limit reached for this API key"));
    }

    let result = sqlx::query("INSERT INTO users(id, identity_public_key, pubkey_hash, max_rooms, api_key_hash) VALUES(?,?,?,5,?)")
        .bind(id.to_string()).bind(&public_key).bind(&pk_hash).bind(&kh).execute(&mut *tx).await;
    if let Err(e) = result {
        let dup = e.as_database_error().map(|d| d.is_unique_violation()).unwrap_or(false);
        return Err(if dup { ApiError::Conflict("public key already registered") } else { e.into() });
    }

    sqlx::query("INSERT INTO access_tokens(token_hash, user_id, expires_at, api_key_hash) VALUES(?,?,?,?)")
        .bind(hash_token(&token)).bind(id.to_string()).bind(now + TOKEN_TTL_SECS).bind(&kh).execute(&mut *tx).await?;
    tx.commit().await?;

    Ok((StatusCode::CREATED, Json(RegisterResponse { user_id: id, access_token: token, identity_fingerprint: pk_hash, expires_in: TOKEN_TTL_SECS })))
}

async fn login(State(s): State<AppState>, headers: HeaderMap, Json(req): Json<LoginRequest>) -> Result<Json<LoginResponse>, ApiError> {
    let kh = request_key_hash(&headers)?;
    let public_key = parse_pubkey(&req.pubkey)?;
    let pk_hash = hash_pubkey(&public_key);
    let challenge = get_challenge(&s.db, &req.challenge_id, &pk_hash, "login").await?;

    let user: Option<(String, String)> = sqlx::query_as("SELECT id, api_key_hash FROM users WHERE pubkey_hash=?").bind(&pk_hash).fetch_optional(&s.db).await?;
    let (user_id, bound_key) = user.ok_or(ApiError::Unauthorized)?;
    if !bound_key.is_empty() && bound_key != kh {
        log_action(&format!("login_key_mismatch user_id={} supplied_key_hash_prefix={}", user_id, &kh[..8]));
        return Err(ApiError::Unauthorized);
    }

    let message = auth_message("login", &pk_hash, &challenge.id, &challenge.nonce);
    verify_signature(&public_key, &req.signature, &message)?;

    let token = new_token(); let now = now_secs();
    let mut tx = s.wdb.begin().await?;
    consume_challenge(&mut tx, &challenge.id).await?;

    if bound_key.is_empty() {
        sqlx::query("UPDATE users SET api_key_hash=? WHERE id=? AND api_key_hash=''").bind(&kh).bind(&user_id).execute(&mut *tx).await?;
    }
    sqlx::query("INSERT INTO access_tokens(token_hash, user_id, expires_at, api_key_hash) VALUES(?,?,?,?)")
        .bind(hash_token(&token)).bind(&user_id).bind(now + TOKEN_TTL_SECS).bind(&kh).execute(&mut *tx).await?;
    tx.commit().await?;

    Ok(Json(LoginResponse { user_id: Uuid::parse_str(&user_id).map_err(internal)?, access_token: token, expires_in: TOKEN_TTL_SECS }))
}


async fn key_max_boards(s: &AppState, api_key_hash: &str) -> Result<i64, ApiError> {
    let row: Option<(i64,)> = sqlx::query_as(
        "SELECT max_boards FROM api_keys WHERE key_hash=? AND is_active=1 AND (expires_at IS NULL OR expires_at>?)"
    ).bind(api_key_hash).bind(now_secs()).fetch_optional(&s.api_keys_db).await?;
    Ok(row.ok_or(ApiError::Unauthorized)?.0)
}

async fn join(State(s): State<AppState>, headers: HeaderMap, Json(req): Json<JoinRequest>) -> Result<Response, ApiError> {
    let me = resolve_user(&s, &headers).await?;
    let api_key_hash = request_key_hash(&headers)?;
    let code = req.code.trim();
    if code.len() < 24 || code.len() > 256 { return Err(ApiError::BadRequest("join code must be 24-256 characters")); }

    let board_id = derive_board_id(code);
    let max_boards = key_max_boards(&s, &api_key_hash).await?;
    let epoch = s.caches.epoch();

    let mut tx = s.wdb.begin().await?;
    let pinned: Option<(String,)> = sqlx::query_as("SELECT api_key_hash FROM boards WHERE id=?")
        .bind(&board_id).fetch_optional(&mut *tx).await?;
    let board_exists = pinned.is_some();
    let needs_slot = match pinned.as_ref() {
        Some((h,)) if *h == api_key_hash => false,
        Some((h,)) if h.is_empty() => true,
        Some(_) => {
            log_action(&format!("board_key_mismatch board_id={} supplied_key_hash_prefix={}", board_id, &api_key_hash[..8]));
            return Err(ApiError::Unauthorized);
        }
        None => true,
    };
    if needs_slot {
        let count: (i64,) = sqlx::query_as("SELECT COUNT(*) FROM boards WHERE api_key_hash=?")
            .bind(&api_key_hash).fetch_one(&mut *tx).await?;
        if count.0 >= max_boards {
            log_action(&format!("board_limit_reached board_id={} key_hash_prefix={} current={} limit={}", board_id, &api_key_hash[..8], count.0, max_boards));
            return Err(ApiError::TooMany("API key board limit reached; increase max_boards for this API key"));
        }
        if board_exists {
            let r = sqlx::query("UPDATE boards SET api_key_hash=? WHERE id=? AND api_key_hash=''")
                .bind(&api_key_hash).bind(&board_id).execute(&mut *tx).await?;
            if r.rows_affected() != 1 { return Err(ApiError::Unauthorized); }
        } else {
            sqlx::query("INSERT INTO boards(id, api_key_hash) VALUES(?,?)")
                .bind(&board_id).bind(&api_key_hash).execute(&mut *tx).await?;
        }
    }

    let is_member: Option<(i64,)> = sqlx::query_as("SELECT 1 FROM board_members WHERE board_id=? AND user_id=?")
        .bind(&board_id).bind(&me).fetch_optional(&mut *tx).await?;
    if is_member.is_none() {
        let members: (i64,) = sqlx::query_as("SELECT COUNT(*) FROM board_members WHERE board_id=?")
            .bind(&board_id).fetch_one(&mut *tx).await?;
        if members.0 >= s.cfg.max_board_members {
            log_action(&format!("board_full board_id={} user_id={} members={}", board_id, me, members.0));
            return Err(ApiError::Conflict("board is full"));
        }
        sqlx::query("INSERT INTO board_members(board_id, user_id) VALUES(?,?)")
            .bind(&board_id).bind(&me).execute(&mut *tx).await?;
    }
    tx.commit().await?;
    log_action(&format!("board_join board_id={} user_id={} key_hash_prefix={}", board_id, me, &api_key_hash[..8]));
    if s.caches.epoch() == epoch { s.caches.members.put((board_id.clone(), me.clone()), ()); }

    let rows: Vec<(String, Vec<u8>)> = sqlx::query_as(
        "SELECT u.id, u.identity_public_key FROM board_members m JOIN users u ON u.id=m.user_id WHERE m.board_id=? AND m.user_id!=?")
        .bind(&board_id).bind(&me).fetch_all(&s.db).await?;
    let peers = rows.into_iter().map(|(id, pk)| peer_info(id, &pk)).collect();

    Ok((StatusCode::OK, Json(JoinResponse { status: "paired", board_id, peers })).into_response())
}

async fn list_boards(State(s): State<AppState>, headers: HeaderMap) -> Result<Json<Vec<BoardSummary>>, ApiError> {
    let me = resolve_user(&s, &headers).await?;
    let rows: Vec<(String, String, Vec<u8>, String, Option<i64>)> = sqlx::query_as("SELECT m1.board_id, u.id, u.identity_public_key, b.created_at, (SELECT MAX(id) FROM messages WHERE board_id=m1.board_id AND lane='messages') FROM board_members m1 JOIN boards b ON b.id=m1.board_id JOIN board_members m2 ON m2.board_id=m1.board_id AND m2.user_id!=m1.user_id JOIN users u ON u.id=m2.user_id WHERE m1.user_id=? ORDER BY m1.created_at, m1.board_id").bind(&me).fetch_all(&s.db).await?;
    Ok(Json(rows.into_iter().map(|(board_id, uid, pk, created_at, last_message_id)| BoardSummary { board_id, peer: peer_info(uid, &pk), created_at, last_message_id }).collect()))
}

async fn check_membership(s: &AppState, board_id: &str, user_id: &str) -> Result<(), ApiError> {
    let key = (board_id.to_string(), user_id.to_string());
    if s.caches.members.get(&key).is_some() { return Ok(()); }
    let found: Option<(i64,)> = sqlx::query_as("SELECT 1 FROM board_members WHERE board_id=? AND user_id=?").bind(board_id).bind(user_id).fetch_optional(&s.db).await?;
    if found.is_some() { s.caches.members.put(key, ()); Ok(()) } else { Err(ApiError::Forbidden) }
}

async fn authorize_board(s: &AppState, headers: &HeaderMap, board_id: &str) -> Result<String, ApiError> {
    let api_key = headers.get(API_KEY_HEADER).and_then(|v| v.to_str().ok()).map(str::trim)
        .filter(|v| !v.is_empty()).ok_or(ApiError::Unauthorized)?;
    let supplied_hash = hash_token(api_key);
    let pinned: Option<(String,)> = sqlx::query_as("SELECT api_key_hash FROM boards WHERE id=?")
        .bind(board_id).fetch_optional(&s.db).await?;
    let (pinned_hash,) = pinned.ok_or(ApiError::NotFound)?;
    if pinned_hash.is_empty() || pinned_hash != supplied_hash {
        log_action(&format!("board_key_mismatch action=access board_id={} supplied_key_hash_prefix={}", board_id, &supplied_hash[..8]));
        return Err(ApiError::Unauthorized);
    }
    let user_id = resolve_user(s, headers).await?;
    check_membership(s, board_id, &user_id).await?;
    Ok(user_id)
}

fn validate_lane(lane: &str) -> Result<&str, ApiError> { match lane { "messages" | "auth" => Ok(lane), _ => Err(ApiError::NotFound) } }

async fn fetch_messages(db: &SqlitePool, board_id: &str, lane: &str, after: i64, limit: i64, exclude_sender: Option<&str>) -> Result<Vec<Message>, ApiError> {
    let mut rows = sqlx::query_as::<_, Message>(
        "SELECT id, board_id, lane, sender_user_id, body, created_at, CAST(strftime('%s',created_at) AS INTEGER) AS ts \
         FROM messages WHERE board_id=? AND lane=? AND id>? AND (? IS NULL OR sender_user_id != ?) ORDER BY id ASC LIMIT ?")
        .bind(board_id).bind(lane).bind(after).bind(exclude_sender).bind(exclude_sender).bind(limit)
        .fetch_all(db).await?;
    let mut total = 0usize;
    let keep = rows.iter().position(|m| { total += m.body.len(); total > MAX_RESPONSE_BODY_BYTES });
    if let Some(k) = keep { rows.truncate(k.max(1)); }
    Ok(rows)
}

async fn read_messages(State(s): State<AppState>, headers: HeaderMap, Path((board_id, lane)): Path<(String, String)>, Query(q): Query<ReadQuery>) -> Result<Response, ApiError> {
    let lane = validate_lane(&lane)?;
    let user_id = authorize_board(&s, &headers, &board_id).await?;
    let limit = q.limit.unwrap_or(DEFAULT_PAGE).clamp(1, MAX_PAGE);
    let exclude = if matches!(q.peer_only.as_deref(), Some("1") | Some("true")) { Some(user_id.as_str()) } else { None };

    let after = match q.after.as_deref() {
        None | Some("") => 0,
        Some("latest") => {
            let mx: (Option<i64>,) = sqlx::query_as("SELECT MAX(id) FROM messages WHERE board_id=? AND lane=?").bind(&board_id).bind(lane).fetch_one(&s.db).await?;
            return Ok(([("x-last-id", mx.0.unwrap_or(0).to_string())], Json(Vec::<Message>::new())).into_response());
        }
        Some(n) => n.parse::<i64>().map_err(|_| ApiError::BadRequest("after must be an integer or 'latest'"))?.max(0),
    };

    let mut rows = fetch_messages(&s.db, &board_id, lane, after, limit, exclude).await?;
    let wait = Duration::from_secs(q.wait.unwrap_or(0).min(s.cfg.max_wait_secs));
    if rows.is_empty() && !wait.is_zero() {
        let deadline = tokio::time::Instant::now() + wait;
        let notify = s.notify.get(&board_id);
        loop {
            let notified = notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            rows = fetch_messages(&s.db, &board_id, lane, after, limit, exclude).await?;
            if !rows.is_empty() { break; }
            if tokio::time::timeout_at(deadline, notified).await.is_err() {
                rows = fetch_messages(&s.db, &board_id, lane, after, limit, exclude).await?;
                break;
            }
            let alive: Option<(i64,)> = sqlx::query_as("SELECT 1 FROM boards WHERE id=?").bind(&board_id).fetch_optional(&s.db).await?;
            if alive.is_none() { return Err(ApiError::NotFound); }
        }
    }
    let last = rows.last().map(|m| m.id).unwrap_or(after);
    Ok(([("x-last-id", last.to_string())], Json(rows)).into_response())
}

async fn write_message(State(s): State<AppState>, headers: HeaderMap, Path((board_id, lane)): Path<(String, String)>, Json(req): Json<PutMessageRequest>) -> Result<impl IntoResponse, ApiError> {
    let lane = validate_lane(&lane)?;
    let user_id = authorize_board(&s, &headers, &board_id).await?; 
    if req.body.is_empty() || req.body.len() > MAX_MESSAGE_BYTES { return Err(ApiError::BadRequest("body must be 1-262144 bytes")); }
    let kh = request_key_hash(&headers)?;
    let boards = s.caches.api_keys.get(&kh).unwrap_or(1);
    if !s.limits.take(&s.cfg, &kh, boards, req.body.len()) {
        log_action(&format!("write_rate_limited board_id={} key_hash_prefix={}", board_id, &kh[..8]));
        return Err(ApiError::TooMany("write budget for this API key exceeded; retry shortly"));
    }
    let client_id = match req.client_id.as_deref() {
        None => None,
        Some(c) if (1..=64).contains(&c.len()) && c.bytes().all(|b| b.is_ascii_graphic()) => Some(c),
        Some(_) => return Err(ApiError::BadRequest("client_id must be 1-64 printable ASCII characters")),
    };

    
    let inserted: Option<(i64, String, i64)> = sqlx::query_as(
        "INSERT INTO messages(board_id, lane, sender_user_id, body, client_id) VALUES(?,?,?,?,?) \
         ON CONFLICT DO NOTHING RETURNING id, created_at, CAST(strftime('%s',created_at) AS INTEGER)")
        .bind(&board_id).bind(lane).bind(&user_id).bind(req.body.as_str()).bind(client_id)
        .fetch_optional(&s.wdb).await
        .map_err(|e| {
            
            if e.as_database_error().map(|d| d.is_foreign_key_violation()).unwrap_or(false) { ApiError::NotFound } else { e.into() }
        })?;

    let (id, created_at, ts, status) = match inserted {
        Some((id, created_at, ts)) => {
            s.notify.get(&board_id).notify_waiters();
            (id, created_at, ts, StatusCode::CREATED)
        }
        None => {
            let cid = client_id.ok_or(ApiError::Internal)?;
            let (id, created_at, ts): (i64, String, i64) = sqlx::query_as(
                "SELECT id, created_at, CAST(strftime('%s',created_at) AS INTEGER) FROM messages WHERE board_id=? AND lane=? AND sender_user_id=? AND client_id=?")
                .bind(&board_id).bind(lane).bind(&user_id).bind(cid).fetch_one(&s.db).await?;
            (id, created_at, ts, StatusCode::OK)
        }
    };
    Ok((status, Json(MessageAck { id, board_id, lane: lane.to_string(), created_at, ts })))
}

async fn delete_board(State(s): State<AppState>, headers: HeaderMap, Path(board_id): Path<String>) -> Result<StatusCode, ApiError> {
    let user_id = authorize_board(&s, &headers, &board_id).await?;
    let key_hash = request_key_hash(&headers)?;

    let mut tx = s.wdb.begin().await?;
    let gone = sqlx::query("DELETE FROM boards WHERE id=? AND api_key_hash=?")
        .bind(&board_id).bind(&key_hash).execute(&mut *tx).await?;
    if gone.rows_affected() != 1 { return Err(ApiError::NotFound); }
    for sql in ["DELETE FROM messages WHERE board_id=?", "DELETE FROM board_members WHERE board_id=?", "DELETE FROM api_key_boards WHERE board_id=?"] {
        sqlx::query(sql).bind(&board_id).execute(&mut *tx).await?;
    }
    tx.commit().await?;

    log_action(&format!("board_destroy board_id={} user_id={} key_hash_prefix={}", board_id, user_id, &key_hash[..8]));
    s.caches.forget_board(&board_id);
    s.notify.get(&board_id).notify_waiters();
    s.notify.remove(&board_id);
    Ok(StatusCode::NO_CONTENT)
}

async fn health(State(s): State<AppState>) -> Result<Json<serde_json::Value>, ApiError> {
    sqlx::query("SELECT 1").execute(&s.db).await?;
    sqlx::query("SELECT 1").execute(&s.api_keys_db).await?;
    Ok(Json(serde_json::json!({"status": "ok"})))
}

async fn info(meta: Option<axum::Extension<tls::ConnMeta>>) -> Json<serde_json::Value> {
    let m = meta.map(|axum::Extension(m)| m);
    Json(serde_json::json!({
        "name": "QCtrl API",
        "auth": "ML-DSA-87",
        "version": env!("CARGO_PKG_VERSION"),
        "connection": m.map(|m| serde_json::json!({ "tls": m.tls, "post_quantum": m.post_quantum })),
    }))
}

async fn me(State(s): State<AppState>, headers: HeaderMap) -> Result<Json<serde_json::Value>, ApiError> {
    let user_id = resolve_user(&s, &headers).await?;
    let row: (String, Vec<u8>, i64) = sqlx::query_as("SELECT id, identity_public_key, max_rooms FROM users WHERE id=?")
        .bind(&user_id).fetch_one(&s.db).await?;
    Ok(Json(serde_json::json!({
        "user_id": row.0,
        "identity_fingerprint": hash_pubkey(&row.1),
        "max_rooms": row.2
    })))
}