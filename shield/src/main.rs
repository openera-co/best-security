//! Shield: a self-patching reverse proxy that sits in front of any website,
//! whatever language the site is written in.
//!
//!   client --> shield (inspect, rate-limit, ban, harden headers) --> your app
//!
//! Rules and the learned traffic profile are hot-reloaded from disk, so the
//! learner can patch the shield while it keeps serving traffic.

mod anomaly;
mod inspect;
mod limiter;
mod normalize;
mod rules;

use axum::{
    body::{Body, Bytes},
    extract::{ConnectInfo, Request, State},
    http::{header, request::Parts, HeaderMap, HeaderName, HeaderValue, StatusCode},
    response::Response,
    Router,
};
use std::{
    net::{IpAddr, SocketAddr},
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicU64, Ordering::Relaxed},
        Arc, RwLock,
    },
    time::{Duration, SystemTime, UNIX_EPOCH},
};

fn env_or(k: &str, d: &str) -> String {
    std::env::var(k).unwrap_or_else(|_| d.to_string())
}

fn env_num<T: std::str::FromStr>(k: &str, d: T) -> T {
    std::env::var(k).ok().and_then(|v| v.parse().ok()).unwrap_or(d)
}

struct Config {
    upstream: String,
    rules_path: PathBuf,
    profile_path: PathBuf,
    threshold: i32,
    block: bool,
    max_body: usize,
    trust_xff: bool,
    admin: bool,
    csp: String,
}

#[derive(Default)]
struct Stats {
    total: AtomicU64,
    blocked: AtomicU64,
    rate_limited: AtomicU64,
    banned: AtomicU64,
    forwarded: AtomicU64,
    upstream_errors: AtomicU64,
}

struct App {
    cfg: Config,
    rules: RwLock<Arc<rules::RuleSet>>,
    profile: RwLock<Arc<anomaly::Profile>>,
    limiter: limiter::Limiter,
    client: reqwest::Client,
    log: tokio::sync::mpsc::UnboundedSender<String>,
    stats: Stats,
    seq: AtomicU64,
}

impl App {
    fn rules(&self) -> Arc<rules::RuleSet> {
        self.rules.read().unwrap_or_else(|e| e.into_inner()).clone()
    }
    fn profile(&self) -> Arc<anomaly::Profile> {
        self.profile.read().unwrap_or_else(|e| e.into_inner()).clone()
    }
}

fn now_ms() -> u128 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_millis()).unwrap_or(0)
}

fn mtime(p: &Path) -> Option<SystemTime> {
    std::fs::metadata(p).and_then(|m| m.modified()).ok()
}

const HOP: &[&str] = &[
    "connection", "keep-alive", "proxy-authenticate", "proxy-authorization", "proxy-connection", "te", "trailer",
    "transfer-encoding", "upgrade", "host", "content-length",
];

fn add_security_headers(h: &mut HeaderMap, csp: &str) {
    let mut set = |k: &'static str, v: &str| {
        let name = HeaderName::from_static(k);
        if !h.contains_key(&name) && !v.is_empty() {
            if let Ok(v) = HeaderValue::from_str(v) {
                h.insert(name, v);
            }
        }
    };
    set("x-content-type-options", "nosniff");
    set("x-frame-options", "DENY");
    set("referrer-policy", "no-referrer");
    set("strict-transport-security", "max-age=31536000; includeSubDomains");
    set("cross-origin-opener-policy", "same-origin");
    set("content-security-policy", csp);
}

fn reply(app: &App, status: StatusCode, body: String) -> Response {
    let mut r = Response::new(Body::from(body));
    *r.status_mut() = status;
    r.headers_mut().insert(header::CONTENT_TYPE, HeaderValue::from_static("application/json"));
    add_security_headers(r.headers_mut(), &app.cfg.csp);
    r
}

fn client_ip(app: &App, peer: SocketAddr, h: &HeaderMap) -> IpAddr {
    if app.cfg.trust_xff {
        if let Some(ip) = h
            .get("x-forwarded-for")
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.split(',').next())
            .and_then(|v| v.trim().parse().ok())
        {
            return ip;
        }
    }
    peer.ip()
}

async fn handle(State(app): State<Arc<App>>, ConnectInfo(peer): ConnectInfo<SocketAddr>, req: Request) -> Response {
    app.stats.total.fetch_add(1, Relaxed);
    let rid = format!("{:x}-{:x}", now_ms(), app.seq.fetch_add(1, Relaxed));

    if req.uri().path().starts_with("/__shield/") {
        if app.cfg.admin && peer.ip().is_loopback() {
            return admin(&app, req).await;
        }
        return reply(&app, StatusCode::NOT_FOUND, "{\"error\":\"not found\"}".into());
    }

    let ip = client_ip(&app, peer, req.headers());
    match app.limiter.check(ip) {
        limiter::Verdict::Allow => {}
        limiter::Verdict::RateLimited => {
            app.stats.rate_limited.fetch_add(1, Relaxed);
            return reply(&app, StatusCode::TOO_MANY_REQUESTS, "{\"error\":\"slow down\"}".into());
        }
        limiter::Verdict::Banned => {
            app.stats.banned.fetch_add(1, Relaxed);
            return reply(&app, StatusCode::FORBIDDEN, format!("{{\"error\":\"blocked\",\"request_id\":\"{rid}\"}}"));
        }
    }

    let (parts, body) = req.into_parts();
    if parts.uri.to_string().len() > 8192 {
        return reply(&app, StatusCode::URI_TOO_LONG, "{\"error\":\"uri too long\"}".into());
    }
    let body = match axum::body::to_bytes(body, app.cfg.max_body).await {
        Ok(b) => b,
        Err(_) => return reply(&app, StatusCode::PAYLOAD_TOO_LARGE, "{\"error\":\"body too large\"}".into()),
    };

    let rules = app.rules();
    let profile = app.profile();
    let findings = inspect::inspect(&rules, &profile, &parts, &body);
    let score: i32 = findings.iter().map(|f| f.score).sum();
    let block = score >= app.cfg.threshold;

    if score > 0 {
        let ev = serde_json::json!({
            "ts": now_ms() as u64, "id": rid, "ip": ip.to_string(), "method": parts.method.as_str(),
            "uri": parts.uri.to_string(), "action": if block && app.cfg.block { "block" } else if block { "would-block" } else { "allow" },
            "score": score, "findings": findings,
        });
        let _ = app.log.send(ev.to_string());
    }

    if block && app.cfg.block {
        app.stats.blocked.fetch_add(1, Relaxed);
        if app.limiter.strike(ip) {
            eprintln!("[shield] banned {ip}");
        }
        return reply(&app, StatusCode::FORBIDDEN, format!("{{\"error\":\"blocked\",\"request_id\":\"{rid}\"}}"));
    }
    forward(&app, parts, body, ip).await
}

async fn forward(app: &App, parts: Parts, body: Bytes, ip: IpAddr) -> Response {
    let pq = parts.uri.path_and_query().map(|p| p.as_str()).unwrap_or("/");
    let url = format!("{}{}", app.cfg.upstream.trim_end_matches('/'), pq);
    let mut rb = app.client.request(parts.method.clone(), &url);
    for (k, v) in parts.headers.iter() {
        let n = k.as_str();
        if HOP.contains(&n) || n == "x-forwarded-for" || n == "x-real-ip" {
            continue;
        }
        rb = rb.header(k, v);
    }
    if let Some(host) = parts.headers.get(header::HOST) {
        rb = rb.header("x-forwarded-host", host);
    }
    rb = rb.header("x-forwarded-for", ip.to_string()).header("x-real-ip", ip.to_string());

    match rb.body(body).send().await {
        Ok(resp) => {
            app.stats.forwarded.fetch_add(1, Relaxed);
            let mut out = Response::builder().status(resp.status());
            if let Some(h) = out.headers_mut() {
                for (k, v) in resp.headers() {
                    let n = k.as_str();
                    if HOP.contains(&n) || n == "server" || n == "x-powered-by" || n == "x-aspnet-version" {
                        continue;
                    }
                    h.append(k.clone(), v.clone());
                }
                add_security_headers(h, &app.cfg.csp);
            }
            let bytes = resp.bytes().await.unwrap_or_default();
            out.body(Body::from(bytes)).unwrap_or_else(|_| Response::new(Body::empty()))
        }
        Err(e) => {
            app.stats.upstream_errors.fetch_add(1, Relaxed);
            eprintln!("[shield] upstream error: {e}");
            reply(app, StatusCode::BAD_GATEWAY, "{\"error\":\"upstream unavailable\"}".into())
        }
    }
}

/// Loopback-only admin API used by the learner.
async fn admin(app: &App, req: Request) -> Response {
    let path = req.uri().path().to_string();
    match path.as_str() {
        "/__shield/stats" => {
            let s = &app.stats;
            let body = serde_json::json!({
                "total": s.total.load(Relaxed), "blocked": s.blocked.load(Relaxed),
                "rate_limited": s.rate_limited.load(Relaxed), "banned_hits": s.banned.load(Relaxed),
                "forwarded": s.forwarded.load(Relaxed), "upstream_errors": s.upstream_errors.load(Relaxed),
                "rules": app.rules().defs.len(), "profiled_params": app.profile().params.len(),
                "banned_ips": app.limiter.banned(),
            });
            reply(app, StatusCode::OK, body.to_string())
        }
        // POST a JSON array of raw strings; get back how the shield sees each one.
        "/__shield/normalize" => {
            let body = axum::body::to_bytes(req.into_body(), 16 << 20).await.unwrap_or_default();
            let items: Vec<String> = match serde_json::from_slice(&body) {
                Ok(v) => v,
                Err(e) => return reply(app, StatusCode::BAD_REQUEST, serde_json::json!({"error": e.to_string()}).to_string()),
            };
            let rules = app.rules();
            let profile = anomaly::Profile::default();
            let out: Vec<serde_json::Value> = items
                .iter()
                .map(|raw| {
                    let mut c = inspect::Ctx::new(&rules, &profile);
                    let decoded = c.scan("probe", raw, true);
                    serde_json::json!({
                        "decoded": decoded,
                        "normalized": normalize::canonical(&decoded),
                        "folded": normalize::fold(&decoded),
                        "score": c.score(),
                        "matched": c.out.iter().map(|f| f.rule.clone()).collect::<Vec<_>>(),
                    })
                })
                .collect();
            reply(app, StatusCode::OK, serde_json::Value::Array(out).to_string())
        }
        _ => reply(app, StatusCode::NOT_FOUND, "{\"error\":\"unknown admin endpoint\"}".into()),
    }
}

#[tokio::main]
async fn main() {
    let listen = env_or("SHIELD_LISTEN", "127.0.0.1:8080");
    let log_path = PathBuf::from(env_or("SHIELD_LOG", "logs/events.jsonl"));
    let cfg = Config {
        upstream: env_or("SHIELD_UPSTREAM", "http://127.0.0.1:9000"),
        rules_path: PathBuf::from(env_or("SHIELD_RULES", "rules/rules.json")),
        profile_path: PathBuf::from(env_or("SHIELD_PROFILE", "rules/profile.json")),
        threshold: env_num("SHIELD_THRESHOLD", 5),
        block: env_or("SHIELD_MODE", "block") != "monitor",
        max_body: env_num("SHIELD_MAX_BODY", 1 << 20),
        trust_xff: env_or("SHIELD_TRUST_XFF", "0") == "1",
        admin: env_or("SHIELD_ADMIN", "1") == "1",
        csp: env_or(
            "SHIELD_CSP",
            "default-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'; form-action 'self'",
        ),
    };

    let rules = match rules::RuleSet::load(&cfg.rules_path) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("[shield] cannot load rules: {e}");
            std::process::exit(1);
        }
    };
    let profile = anomaly::Profile::load(&cfg.profile_path).unwrap_or_else(|e| {
        eprintln!("[shield] ignoring bad profile: {e}");
        anomaly::Profile::default()
    });
    eprintln!("[shield] {} rules, {} profiled params, upstream {}", rules.defs.len(), profile.params.len(), cfg.upstream);

    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<String>();
    tokio::spawn(async move {
        use std::io::Write;
        if let Some(p) = log_path.parent() {
            let _ = std::fs::create_dir_all(p);
        }
        let mut f = std::fs::OpenOptions::new().create(true).append(true).open(&log_path).ok();
        if f.is_none() {
            eprintln!("[shield] cannot open log {}, events will be dropped", log_path.display());
        }
        while let Some(line) = rx.recv().await {
            if let Some(f) = f.as_mut() {
                let _ = writeln!(f, "{line}");
            }
        }
    });

    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(30))
        .pool_max_idle_per_host(64)
        .build()
        .expect("http client");

    let app = Arc::new(App {
        limiter: limiter::Limiter::new(
            env_num("SHIELD_RATE", 50.0),
            env_num("SHIELD_BURST", 100.0),
            env_num("SHIELD_BAN_STRIKES", 10),
            env_num("SHIELD_BAN_SECS", 600),
        ),
        rules: RwLock::new(Arc::new(rules)),
        profile: RwLock::new(Arc::new(profile)),
        cfg,
        client,
        log: tx,
        stats: Stats::default(),
        seq: AtomicU64::new(0),
    });

    // Hot reload: the learner patches the rules while we keep serving.
    let watcher = app.clone();
    tokio::spawn(async move {
        let mut last_r = mtime(&watcher.cfg.rules_path);
        let mut last_p = mtime(&watcher.cfg.profile_path);
        loop {
            tokio::time::sleep(Duration::from_millis(500)).await;
            let r = mtime(&watcher.cfg.rules_path);
            if r != last_r {
                match rules::RuleSet::load(&watcher.cfg.rules_path) {
                    Ok(rs) => {
                        eprintln!("[shield] reloaded {} rules", rs.defs.len());
                        *watcher.rules.write().unwrap_or_else(|e| e.into_inner()) = Arc::new(rs);
                        last_r = r;
                    }
                    Err(e) => eprintln!("[shield] rule reload failed, keeping previous rules: {e}"),
                }
            }
            let p = mtime(&watcher.cfg.profile_path);
            if p != last_p {
                match anomaly::Profile::load(&watcher.cfg.profile_path) {
                    Ok(pr) => {
                        eprintln!("[shield] reloaded profile ({} params)", pr.params.len());
                        *watcher.profile.write().unwrap_or_else(|e| e.into_inner()) = Arc::new(pr);
                        last_p = p;
                    }
                    Err(e) => eprintln!("[shield] profile reload failed, keeping previous: {e}"),
                }
            }
            watcher.limiter.cleanup();
        }
    });

    let router = Router::new().fallback(handle).with_state(app);
    let listener = tokio::net::TcpListener::bind(&listen).await.unwrap_or_else(|e| {
        eprintln!("[shield] cannot bind {listen}: {e}");
        std::process::exit(1);
    });
    eprintln!("[shield] listening on {listen}");
    axum::serve(listener, router.into_make_service_with_connect_info::<SocketAddr>()).await.expect("server");
}
