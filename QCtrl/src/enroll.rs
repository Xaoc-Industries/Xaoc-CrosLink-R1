use super::*;
use lettre::{
    message::{Mailbox, SinglePart},
    transport::smtp::authentication::Credentials,
    AsyncSmtpTransport, AsyncTransport, Message, Tokio1Executor,
};

const STALE_PENDING_SECS: i64 = 600;
const FREE_EMAIL_MSG: &str = "Please use your work or organization email address. Free email providers such as Gmail and Yahoo are not accepted.";

const FREE_MAIL: &[&str] = &[
    "gmail.com", "googlemail.com", "icloud.com", "me.com", "mac.com", "aol.com", "aim.com", "aol.ca",
    "outlook.com", "outlook.ca", "outlook.co.uk", "outlook.fr", "outlook.de", "outlook.es", "outlook.it", "outlook.com.au",
    "outlook.in", "outlook.jp", "outlook.com.br", "outlook.ie", "outlook.at", "outlook.be", "outlook.dk", "outlook.pt",
    "outlook.cl", "outlook.cz", "outlook.co.nz", "outlook.sg", "outlook.sa", "outlook.kr", "outlook.com.tr", "outlook.hu",
    "live.com", "live.ca", "live.co.uk", "live.fr", "live.de", "live.it", "live.nl", "live.com.au", "live.se", "live.no",
    "live.dk", "live.jp", "live.ie", "live.at", "live.be", "live.hk", "live.cn", "live.com.mx", "live.com.ar", "live.cl",
    "msn.com", "passport.com", "windowslive.com",
    "ymail.com", "rocketmail.com",
    "proton.me", "protonmail.com", "protonmail.ch", "pm.me", "tutanota.com", "tutanota.de", "tutamail.com", "tuta.com", "tuta.io",
    "fastmail.com", "fastmail.fm", "hushmail.com", "runbox.com", "mailfence.com", "zoho.com", "zohomail.com", "zohomail.eu",
    "mail.com", "email.com", "usa.com", "inbox.com", "web.de", "freenet.de", "libero.it", "laposte.net", "seznam.cz",
    "wp.pl", "o2.pl", "interia.pl", "onet.pl", "abv.bg", "ukr.net", "rambler.ru", "mail.ru", "inbox.ru", "list.ru", "bk.ru",
    "ya.ru", "qq.com", "foxmail.com", "163.com", "126.com", "yeah.net", "188.com", "139.com", "sina.com", "sina.cn", "sohu.com",
    "naver.com", "daum.net", "hanmail.net", "rediffmail.com",
];
const FREE_MAIL_FAMILIES: &[&str] = &["yahoo", "hotmail", "gmx", "yandex"];

fn domain_under(domain: &str, d: &str) -> bool {
    domain == d || domain.strip_suffix(d).map_or(false, |p| p.ends_with('.'))
}

fn is_free_mail(domain: &str, extra: &[String], allow: &[String]) -> bool {
    if allow.iter().any(|d| domain_under(domain, d)) { return false; }
    if FREE_MAIL.iter().any(|d| domain_under(domain, d)) || extra.iter().any(|d| domain_under(domain, d)) { return true; }
    let labels: Vec<&str> = domain.split('.').collect();
    (0..labels.len()).any(|i| {
        FREE_MAIL_FAMILIES.contains(&labels[i]) && {
            let rest = &labels[i + 1..];
            rest.len() == 1 || (rest.len() == 2 && matches!(rest[0], "co" | "com" | "org" | "net" | "ne" | "or" | "ac"))
        }
    })
}

fn env_domains(name: &str) -> Vec<String> {
    std::env::var(name).unwrap_or_default().split(',')
        .map(|d| d.trim().trim_start_matches('@').trim_matches('.').to_ascii_lowercase()).filter(|d| !d.is_empty()).collect()
}

fn clean_label(raw: &str, max: usize, extra_ok: impl Fn(char) -> bool) -> String {
    raw.chars().filter(|&c| c.is_ascii_graphic() && extra_ok(c)).take(max).collect()
}

struct ContactMeta { source: String, notice: String }
const ENROLL_OK_MSG: &str = "If this address can be enrolled, an email with your API key is on its way. Check your spam folder; if nothing arrives within 10 minutes, submit the form again.";

pub(crate) struct EnrollCtx {
    mailer: AsyncSmtpTransport<Tokio1Executor>,
    from: Mailbox,
    limiter: RateLimiter,
    permits: Arc<Semaphore>,
    trust_proxy: bool,
    default_max_boards: i64,
    block_extra: Vec<String>,
    allow_domains: Vec<String>,
}

impl EnrollCtx {
    pub(crate) fn from_env() -> Option<Self> {
        let user = std::env::var("QCTRL_SMTP_USER").ok().filter(|v| !v.is_empty())?;
        let pass = std::env::var("QCTRL_SMTP_PASS").ok().filter(|v| !v.is_empty())?;
        let host = std::env::var("QCTRL_SMTP_HOST").unwrap_or_else(|_| "smtp.gmail.com".into());
        let port = env_i64("QCTRL_SMTP_PORT", 587) as u16;
        let from_s = std::env::var("QCTRL_SMTP_FROM").unwrap_or_else(|_| user.clone());
        let from: Mailbox = match from_s.parse() {
            Ok(m) => m,
            Err(e) => { log_action(&format!("enroll_disabled reason=bad_from error={e}")); return None; }
        };
        let local_plain = matches!(std::env::var("QCTRL_SMTP_INSECURE_LOCAL").as_deref(), Ok("1") | Ok("true"))
            && matches!(host.as_str(), "127.0.0.1" | "localhost" | "::1");
        let builder = if local_plain { Ok(AsyncSmtpTransport::<Tokio1Executor>::builder_dangerous(&host)) }
            else if port == 465 { AsyncSmtpTransport::<Tokio1Executor>::relay(&host) }
            else { AsyncSmtpTransport::<Tokio1Executor>::starttls_relay(&host) };
        let mailer = match builder {
            Ok(b) => b.port(port).credentials(Credentials::new(user, pass)).timeout(Some(Duration::from_secs(120))).build(),
            Err(e) => { log_action(&format!("enroll_disabled reason=smtp_setup error={e}")); return None; }
        };
        log_action(&format!("enroll_enabled smtp_host={host} port={port}"));
        Some(Self {
            mailer,
            from,
            limiter: RateLimiter::new(
                Duration::from_secs(3600),
                env_i64("QCTRL_ENROLL_PER_IP_HOUR", 5).max(1) as usize,
                env_i64("QCTRL_ENROLL_GLOBAL_HOUR", 60).max(1) as usize,
            ),
            permits: Arc::new(Semaphore::new(env_i64("QCTRL_ENROLL_CONCURRENCY", 6).clamp(1, 64) as usize)),
            trust_proxy: matches!(std::env::var("QCTRL_TRUST_PROXY").as_deref(), Ok("1") | Ok("true")),
            default_max_boards: env_i64("QCTRL_ENROLL_MAX_BOARDS", 5).clamp(0, 65535),
            block_extra: env_domains("QCTRL_ENROLL_BLOCK_DOMAINS"),
            allow_domains: env_domains("QCTRL_ENROLL_ALLOW_DOMAINS"),
        })
    }
}

struct RateLimiter { window: Duration, ip_max: usize, global_max: usize, state: Mutex<(HashMap<IpAddr, Vec<Instant>>, Vec<Instant>)> }
impl RateLimiter {
    fn new(window: Duration, ip_max: usize, global_max: usize) -> Self {
        Self { window, ip_max, global_max, state: Mutex::new((HashMap::new(), Vec::new())) }
    }
    fn allow_ip(&self, ip: IpAddr) -> bool {
        let now = Instant::now();
        let mut g = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let (per_ip, _) = &mut *g;
        if per_ip.len() > 10_000 {
            per_ip.retain(|_, v| { v.retain(|t| now.duration_since(*t) < self.window); !v.is_empty() });
        }
        let e = per_ip.entry(ip).or_default();
        e.retain(|t| now.duration_since(*t) < self.window);
        if e.len() >= self.ip_max { return false; }
        e.push(now);
        true
    }
    fn allow_global(&self) -> bool {
        let now = Instant::now();
        let mut g = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let (_, global) = &mut *g;
        global.retain(|t| now.duration_since(*t) < self.window);
        if global.len() >= self.global_max { return false; }
        global.push(now);
        true
    }
}

fn client_ip(trust_proxy: bool, headers: &HeaderMap, peer: SocketAddr) -> IpAddr {
    if trust_proxy {
        if let Some(last) = headers.get("x-forwarded-for").and_then(|v| v.to_str().ok()).and_then(|v| v.rsplit(',').next()) {
            if let Ok(ip) = last.trim().parse::<IpAddr>() { return ip; }
        }
    }
    peer.ip()
}

fn parse_email(raw: &str) -> Option<(String, String)> {
    let e = raw.trim().to_ascii_lowercase();
    if e.len() < 6 || e.len() > 254 || !e.is_ascii() { return None; }
    let (local, domain) = e.split_once('@')?;
    if domain.contains('@') || local.is_empty() || local.len() > 64 { return None; }
    if !local.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'%' | b'+' | b'-')) { return None; }
    if local.starts_with('.') || local.ends_with('.') || local.contains("..") { return None; }
    if !domain.contains('.') || domain.len() > 253 { return None; }
    for label in domain.split('.') {
        if label.is_empty() || label.len() > 63 || label.starts_with('-') || label.ends_with('-')
            || !label.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-') { return None; }
    }
    let tld = domain.rsplit('.').next()?;
    if tld.len() < 2 || tld.bytes().all(|b| b.is_ascii_digit()) { return None; }
    e.parse::<lettre::Address>().ok()?;

    let base = local.split('+').next().unwrap_or(local);
    let (cl, cd) = if domain == "gmail.com" || domain == "googlemail.com" { (base.replace('.', ""), "gmail.com") } else { (base.to_string(), domain) };
    if cl.is_empty() { return None; }
    let canon = format!("{cl}@{cd}");
    Some((e.clone(), canon))
}

fn new_api_key() -> String { let mut b = [0u8; 64]; OsRng.fill_bytes(&mut b); B64.encode(b) }

fn build_message(from: &Mailbox, to_email: &str, api_key: &str) -> Result<Message, String> {
    let to: Mailbox = to_email.parse().map_err(|e| format!("{e}"))?;
    let body = format!(
"Welcome to CrosLink.

Your API key (keep it secret):

{api_key}

Install QCore, the desktop controller, separately using the official Xaoc Industries distribution. Open QCore and enter this API key in Settings.

To install QNyx on a Linux device, open QCore and choose Add device > Generate installer. QCore creates a device-specific installer containing the API key, a fresh pairing key, the controller public key and enrollment secret. Copy that installer to the target device and run it with root privileges. QCore is already waiting for the device.

This key is tied to {to_email} and allows a limited number of devices. If you did not request this, you can ignore this message."
    );
    Message::builder()
        .from(from.clone())
        .to(to)
        .subject("Your CrosLink API key")
        .singlepart(SinglePart::plain(body))
        .map_err(|e| e.to_string())
}

async fn enrollment_exists(db: &SqlitePool, email: &str, canon: &str) -> Result<bool, sqlx::Error> {
    let manual: Option<(i64,)> = sqlx::query_as("SELECT 1 FROM api_keys WHERE lower(name) IN (?, ?) LIMIT 1")
        .bind(email).bind(canon).fetch_optional(db).await?;
    if manual.is_some() { return Ok(true); }
    let row: Option<(String, i64)> = sqlx::query_as("SELECT status, updated_at FROM enrollments WHERE email_canon=?")
        .bind(canon).fetch_optional(db).await?;
    Ok(match row {
        Some((st, _)) if st == "active" => true,
        Some((_, upd)) => upd >= now_secs() - STALE_PENDING_SECS,
        None => false,
    })
}

async fn reserve_enrollment(db: &SqlitePool, email: &str, canon: &str, key_hash: &str) -> Result<bool, sqlx::Error> {
    let now = now_secs();
    let manual: Option<(i64,)> = sqlx::query_as("SELECT 1 FROM api_keys WHERE lower(name) IN (?, ?) LIMIT 1")
        .bind(email).bind(canon).fetch_optional(db).await?;
    if manual.is_some() { return Ok(false); }
    let r = sqlx::query(
        "INSERT INTO enrollments(email_canon, email, key_hash, status, created_at, updated_at) VALUES(?,?,?,'pending',?,?) \
         ON CONFLICT(email_canon) DO UPDATE SET email=excluded.email, key_hash=excluded.key_hash, updated_at=excluded.updated_at \
         WHERE enrollments.status='pending' AND enrollments.updated_at < ?")
        .bind(canon).bind(email).bind(key_hash).bind(now).bind(now).bind(now - STALE_PENDING_SECS)
        .execute(db).await?;
    Ok(r.rows_affected() == 1)
}

async fn release_reservation(db: &SqlitePool, canon: &str, key_hash: &str) {
    let _ = sqlx::query("DELETE FROM enrollments WHERE email_canon=? AND key_hash=? AND status='pending'")
        .bind(canon).bind(key_hash).execute(db).await;
}

async fn activate_key(db: &SqlitePool, canon: &str, email: &str, key_hash: &str, max_boards: i64, meta: &ContactMeta) -> Result<bool, sqlx::Error> {
    let mut tx = db.begin().await?;
    let r = sqlx::query("UPDATE enrollments SET status='active', updated_at=? WHERE email_canon=? AND key_hash=? AND status='pending'")
        .bind(now_secs()).bind(canon).bind(key_hash).execute(&mut *tx).await?;
    if r.rows_affected() != 1 { return Ok(false); }
    sqlx::query("INSERT INTO api_keys(key_hash, name, is_active, max_boards) VALUES(?,?,1,?)")
        .bind(key_hash).bind(email).bind(max_boards).execute(&mut *tx).await?;
    sqlx::query("INSERT INTO contacts(email_canon, email, key_hash, source, notice, created_at) VALUES(?,?,?,?,?,?) \
                 ON CONFLICT(email_canon) DO UPDATE SET email=excluded.email, key_hash=excluded.key_hash")
        .bind(canon).bind(email).bind(key_hash).bind(&meta.source).bind(&meta.notice).bind(now_secs())
        .execute(&mut *tx).await?;
    tx.commit().await?;
    Ok(true)
}

async fn run_enrollment(s: AppState, ctx: Arc<EnrollCtx>, email: String, canon: String, key: String, key_hash: String, meta: ContactMeta, _permit: OwnedSemaphorePermit) {
    let tag = key_hash[..8].to_string();

    let msg = match build_message(&ctx.from, &email, &key) {
        Ok(m) => m,
        Err(e) => {
            log_action(&format!("enroll_failed stage=message key_hash_prefix={tag} error={e}"));
            release_reservation(&s.api_keys_db, &canon, &key_hash).await;
            return;
        }
    };
    if let Err(e) = ctx.mailer.send(msg).await {
        log_action(&format!("enroll_failed stage=smtp key_hash_prefix={tag} error={e}"));
        release_reservation(&s.api_keys_db, &canon, &key_hash).await;
        return;
    }

    for attempt in 0..5u32 {
        match activate_key(&s.api_keys_db, &canon, &email, &key_hash, ctx.default_max_boards, &meta).await {
            Ok(true) => { log_action(&format!("enroll_ok key_hash_prefix={tag}")); return; }
            Ok(false) => { log_action(&format!("enroll_superseded key_hash_prefix={tag}")); return; }
            Err(e) => {
                log_action(&format!("enroll_activate_retry key_hash_prefix={tag} attempt={attempt} error={e}"));
                tokio::time::sleep(Duration::from_millis(500u64 << attempt)).await;
            }
        }
    }
    log_action(&format!("enroll_CRITICAL_mailed_but_not_activated key_hash_prefix={tag}"));
}

#[derive(Deserialize)]
pub(crate) struct EnrollRequest {
    email: String,
    #[serde(default)] website: String,
    #[serde(default)] notice: String,
}

static ENROLL_PAGE: std::sync::OnceLock<String> = std::sync::OnceLock::new();
const FALLBACK_ENROLL_PAGE: &str = "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><title>CrosLink sign-up</title></head><body><h1>CrosLink sign-up</h1><form method=\"post\" action=\"/v1/enroll\" onsubmit=\"event.preventDefault();fetch('/v1/enroll',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({email:this.email.value,website:this.website.value})}).then(r=>r.json()).then(j=>{document.getElementById('m').textContent=j.message||j.error})\"><label>Work email <input name=\"email\" type=\"email\" required></label><input name=\"website\" style=\"display:none\" tabindex=\"-1\" autocomplete=\"off\"><button>Send API key</button></form><p id=\"m\"></p></body></html>";

pub(crate) fn load_enroll_page() {
    let path = std::env::var("QCTRL_ENROLL_PAGE").unwrap_or_else(|_| "/etc/qctrl/enroll.html".into());
    let page = match std::fs::read_to_string(&path) {
        Ok(p) => { log_action(&format!("enroll_page path={path} bytes={}", p.len())); p }
        Err(e) => { log_action(&format!("enroll_page path={path} unavailable ({e}); serving the built-in fallback")); FALLBACK_ENROLL_PAGE.to_string() }
    };
    let _ = ENROLL_PAGE.set(page);
}

pub(crate) async fn enroll_page() -> Html<String> {
    Html(ENROLL_PAGE.get().cloned().unwrap_or_else(|| FALLBACK_ENROLL_PAGE.to_string()))
}

fn accepted() -> (StatusCode, Json<serde_json::Value>) {
    (StatusCode::ACCEPTED, Json(serde_json::json!({ "status": "accepted", "message": ENROLL_OK_MSG })))
}

pub(crate) async fn enroll(
    State(s): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(req): Json<EnrollRequest>,
) -> Result<(StatusCode, Json<serde_json::Value>), ApiError> {
    let ctx = s.enroll.clone().ok_or(ApiError::Disabled)?;
    if !ctx.limiter.allow_ip(client_ip(ctx.trust_proxy, &headers, peer)) {
        return Err(ApiError::TooMany("too many sign-up attempts, try again later"));
    }
    if !req.website.is_empty() { return Ok(accepted()); }
    let (email, canon) = parse_email(&req.email).ok_or(ApiError::BadRequest("please enter a valid email address"))?;
    let domain = email.rsplit('@').next().unwrap_or_default();
    if is_free_mail(domain, &ctx.block_extra, &ctx.allow_domains) {
        log_action(&format!("enroll_rejected reason=free_email domain={domain}"));
        return Ok((StatusCode::UNPROCESSABLE_ENTITY, Json(serde_json::json!({ "status": "rejected", "code": "free_email", "error": FREE_EMAIL_MSG }))));
    }
    let meta = ContactMeta {
        source: Some(clean_label(headers.get("origin").and_then(|v| v.to_str().ok()).unwrap_or(""), 100, |_| true)).filter(|v| !v.is_empty()).unwrap_or_else(|| "api".into()),
        notice: clean_label(&req.notice, 64, |c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | ':' | '-')),
    };

    let permit = ctx.permits.clone().try_acquire_owned().map_err(|_| ApiError::Busy)?;
    let key = new_api_key();
    let key_hash = hash_token(&key);
    if enrollment_exists(&s.api_keys_db, &email, &canon).await? {
        log_action(&format!("enroll_skipped reason=exists_or_in_flight email_hash_prefix={}", &hash_token(&canon)[..8]));
        return Ok(accepted());
    }
    if !ctx.limiter.allow_global() {
        return Err(ApiError::TooMany("sign-ups are busy right now, try again later"));
    }
    if !reserve_enrollment(&s.api_keys_db, &email, &canon, &key_hash).await? {
        log_action(&format!("enroll_skipped reason=exists_or_in_flight email_hash_prefix={}", &hash_token(&canon)[..8]));
        return Ok(accepted());
    }
    tokio::spawn(run_enrollment(s.clone(), ctx, email, canon, key, key_hash, meta, permit));
    Ok(accepted())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn blocked(d: &str) -> bool { is_free_mail(d, &[], &[]) }

    #[test]
    fn free_providers_are_refused() {
        for d in ["gmail.com", "googlemail.com", "yahoo.com", "yahoo.co.uk", "yahoo.com.br", "yahoo.fr", "ymail.com", "hotmail.com", "hotmail.co.uk",
                  "hotmail.fr", "outlook.com", "outlook.fr", "live.com", "live.ca", "msn.com", "icloud.com", "me.com", "aol.com", "proton.me",
                  "protonmail.com", "pm.me", "gmx.com", "gmx.de", "gmx.co.uk", "yandex.ru", "mail.ru", "mail.com", "zoho.com", "qq.com", "163.com",
                  "fastmail.com", "tutanota.com", "mail.yahoo.com", "mx.mail.gmail.com", "m.hotmail.co.uk"] {
            assert!(blocked(d), "{d} should be refused");
        }
    }

    #[test]
    fn company_domains_pass() {
        for d in ["example.com", "xaocindustries.com", "notgmail.com", "gmail.com.example.org", "gmailer.io", "mygmx.de", "yahoo.example.com",
                  "gmx.example.com", "yandex.company.co", "live.io", "outlook.io", "hotmail.example.org", "mail.example.com", "proton.example.com",
                  "protonmail.example", "icloud.example.com", "me.example.com"] {
            assert!(!blocked(d), "{d} should be accepted");
        }
    }

    #[test]
    fn overrides() {
        let extra = vec!["rogers.com".to_string()];
        let allow = vec!["gmail.com".to_string(), "partner.yahoo.com".to_string()];
        assert!(is_free_mail("rogers.com", &extra, &[]));
        assert!(is_free_mail("mail.rogers.com", &extra, &[]));
        assert!(!is_free_mail("notrogers.com", &extra, &[]));
        assert!(!is_free_mail("gmail.com", &[], &allow));
        assert!(!is_free_mail("partner.yahoo.com", &[], &allow));
        assert!(is_free_mail("yahoo.com", &[], &allow));
        assert_eq!(env_domains("QCTRL_TEST_UNSET_VAR"), Vec::<String>::new());
    }

    #[test]
    fn enrollment_email_contains_only_the_api_key_and_no_attachments() {
        let from: Mailbox = "QCtrl <noreply@xaocindustries.com>".parse().unwrap();
        let key = "A".repeat(88);
        let msg = build_message(&from, "ops@example.com", &key).unwrap();
        let text = String::from_utf8(msg.formatted()).unwrap();
        assert!(text.contains("Subject: Your CrosLink API key"));
        assert!(text.contains(&key));
        assert!(text.contains("Add device > Generate installer"));
        assert!(text.contains("Content-Type: text/plain"));
        assert!(!text.contains("Content-Disposition: attachment"));
        assert!(!text.contains("multipart/mixed"));
    }

    #[test]
    fn labels_are_sanitised() {
        assert_eq!(clean_label("https://xaocindustries.com", 100, |_| true), "https://xaocindustries.com");
        assert_eq!(clean_label("a b\r\nc\u{7f}\u{e9}d", 100, |_| true), "abcd");
        assert_eq!(clean_label(&"x".repeat(500), 100, |_| true).len(), 100);
        assert_eq!(clean_label("v1 <script>", 64, |c| c.is_ascii_alphanumeric() || c == '-'), "v1script");
    }

    #[test]
    fn domain_is_taken_from_the_parsed_address() {
        for bad in ["a@gmail.com.", "a@@gmail.com", "a@gmail.com\r\nbcc:x@y.z", "a b@gmail.com", "\"a\"@gmail.com", "a@GMAIL.com\u{200b}"] {
            assert!(parse_email(bad).is_none(), "{bad:?}");
        }
        let (e, _) = parse_email("  Someone@GMAIL.COM ").unwrap();
        assert!(blocked(e.rsplit('@').next().unwrap()));
    }
}
