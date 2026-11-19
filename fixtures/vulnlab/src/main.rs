//! Deliberately vulnerable local lab. Bind to 127.0.0.1 only and never expose it.

use std::process::Command;
use std::sync::atomic::{AtomicI64, AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::extract::{Path, Query, Request, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{Html, IntoResponse, Redirect, Response};
use axum::routing::{get, post};
use axum::{Form, Json, Router};
use base64::Engine as _;
use hmac::{Hmac, Mac};
use rusqlite::Connection;
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::Sha256;

#[derive(Clone)]
struct AppState {
    db: Arc<Mutex<Connection>>,
    admin_token: Arc<String>,
    race: Arc<RaceState>,
    cart: Arc<CartState>,
}

struct RaceState {
    coupon_uses: AtomicU32,
    orders: AtomicU32,
    balance: AtomicI64,
}

struct CartState {
    items: AtomicU32,
    total: AtomicI64,
    paid: AtomicU32,
    orders: AtomicU32,
    coupon_uses: AtomicU32,
    paid_without_items: AtomicU32,
}

#[derive(Debug, Deserialize)]
struct CartAddForm {
    price: Option<i64>,
    qty: Option<u32>,
}

#[derive(Debug, Deserialize)]
struct CouponForm {
    code: Option<String>,
}

#[derive(Debug, Deserialize)]
struct RedirectParams {
    next: Option<String>,
}

#[derive(Debug, Deserialize)]
struct CheckoutForm {
    coupon: Option<String>,
    qty: Option<u32>,
}

#[derive(Debug, Deserialize)]
struct SearchParams {
    q: Option<String>,
}

#[derive(Debug, Deserialize)]
struct ProfileParams {
    name: Option<String>,
}

#[derive(Debug, Deserialize)]
struct FetchParams {
    url: Option<String>,
}

#[derive(Debug, Deserialize)]
struct ExportParams {
    file: Option<String>,
}

#[derive(Debug, Deserialize)]
struct LoginForm {
    username: Option<String>,
    password: Option<String>,
}

#[tokio::main]
async fn main() {
    let state = AppState::new();
    let port: u16 = std::env::var("PORT")
        .ok()
        .and_then(|value| value.parse().ok())
        .unwrap_or(8088);

    let app = Router::new()
        .route("/", get(root))
        .route("/health", get(health))
        .route("/api/public", get(public))
        .route("/robots.txt", get(robots))
        .route("/static/app.js", get(app_js))
        .route("/search", get(search))
        .route("/profile", get(profile))
        .route("/api/users/{id}", get(user_by_id))
        .route("/api/debug/env", get(debug_env))
        .route("/fetch", get(fetch))
        .route("/login", post(login))
        .route("/api/me", get(api_me))
        .route("/api/jwt/login", post(jwt_login))
        .route("/api/jwt/me", get(jwt_me))
        .route("/api/jwt/admin", get(jwt_admin))
        .route("/internal/status", get(internal_status))
        .route("/redirect", get(redirect))
        .route("/admin/export", get(admin_export).post(admin_export))
        .route("/checkout", post(checkout))
        .route("/checkout/state", get(checkout_state))
        .route("/checkout/reset", post(checkout_reset))
        .route("/cart/add", post(cart_add))
        .route("/cart/coupon", post(cart_coupon))
        .route("/cart/pay", post(cart_pay))
        .route("/cart/state", get(cart_state))
        .route("/cart/reset", post(cart_reset))
        .layer(middleware::from_fn(fingerprint))
        .with_state(state);

    let listener = tokio::net::TcpListener::bind(("127.0.0.1", port))
        .await
        .expect("bind 127.0.0.1");
    println!("vulnlab listening on http://127.0.0.1:{port}");
    axum::serve(listener, app).await.expect("server");
}

impl AppState {
    fn new() -> Self {
        let conn = Connection::open_in_memory().expect("in-memory sqlite");
        conn.execute_batch(
            "CREATE TABLE users (
                id INTEGER PRIMARY KEY,
                name TEXT NOT NULL,
                role TEXT NOT NULL,
                email TEXT NOT NULL
             );
             INSERT INTO users (id, name, role, email) VALUES
                (1, 'alice', 'user', 'alice@example.test'),
                (2, 'bob', 'user', 'bob@example.test'),
                (3, 'admin', 'admin', 'admin@example.test');",
        )
        .expect("seed database");
        Self {
            db: Arc::new(Mutex::new(conn)),
            admin_token: Arc::new("lab-admin-token-9f42".to_string()),
            race: Arc::new(RaceState {
                coupon_uses: AtomicU32::new(0),
                orders: AtomicU32::new(0),
                balance: AtomicI64::new(100),
            }),
            cart: Arc::new(CartState {
                items: AtomicU32::new(0),
                total: AtomicI64::new(0),
                paid: AtomicU32::new(0),
                orders: AtomicU32::new(0),
                coupon_uses: AtomicU32::new(0),
                paid_without_items: AtomicU32::new(0),
            }),
        }
    }
}

async fn fingerprint(request: Request, next: Next) -> Response {
    let mut response = next.run(request).await;
    response
        .headers_mut()
        .insert("server", HeaderValue::from_static("vulnlab/0.1"));
    response
        .headers_mut()
        .insert("x-powered-by", HeaderValue::from_static("axum"));
    response
}

async fn root() -> Html<&'static str> {
    Html(
        r#"<!doctype html>
<html><head><title>Vulnlab</title>
<script src="/static/app.js"></script>
</head><body>
<h1>Vulnlab</h1>
<p>A deliberately vulnerable application for authorized testing.</p>
<nav>
<a href="/search?q=hello">Search</a>
<a href="/profile?name=guest">Profile</a>
<a href="/api/users/1">User 1</a>
<a href="/api/users/2">User 2</a>
<a href="/api/public">Public API</a>
<a href="/fetch?url=http://127.0.0.1:8088/health">Fetch URL</a>
<a href="/api/debug/env">Debug env</a>
<a href="/api/jwt/admin">JWT admin</a>
</nav>
<form action="/login" method="post">
<input name="username" placeholder="username">
<input name="password" type="password" placeholder="password">
<button type="submit">Login</button>
</form>
<form action="/admin/export" method="get">
<input name="file" value="README.txt">
<button type="submit">Export</button>
</form>
<form action="/checkout" method="post">
<input name="coupon" value="SAVE10">
<input name="qty" value="1">
<button type="submit">Checkout</button>
</form>
<a href="/checkout/state">Checkout state</a>
<a href="/redirect?next=/home">Redirect</a>
<form action="/checkout/reset" method="post"></form>
<div id="user"></div>
</body></html>"#,
    )
}

async fn health() -> Json<Value> {
    Json(json!({"status": "ok", "uptime": "stable"}))
}

async fn public() -> Json<Value> {
    Json(json!({"message": "public endpoint", "version": "1.0"}))
}

async fn robots() -> Response {
    text_response(
        "User-agent: *\nDisallow: /api/debug/\nDisallow: /admin/\n",
        "text/plain",
    )
}

async fn app_js() -> Response {
    text_response(
        r#"const params = new URLSearchParams(location.search);
const id = params.get("id");
const element = document.getElementById("user");
if (id && element) {
  fetch(`/api/users/${id}`)
    .then((response) => response.json())
    .then((data) => { element.innerHTML = data.name; });
}
"#,
        "application/javascript",
    )
}

async fn search(State(state): State<AppState>, Query(params): Query<SearchParams>) -> Response {
    let q = params.q.unwrap_or_default();
    let conn = state.db.lock().expect("db mutex");
    let sql = format!("SELECT id, name, role FROM users WHERE name LIKE '%{q}%'");
    let mut statement = match conn.prepare(&sql) {
        Ok(statement) => statement,
        Err(error) => return sql_error(error, &sql),
    };
    let rows = match statement.query_map([], |row| {
        Ok(json!({
            "id": row.get::<_, i64>(0)?,
            "name": row.get::<_, String>(1)?,
            "role": row.get::<_, String>(2)?,
        }))
    }) {
        Ok(rows) => rows,
        Err(error) => return sql_error(error, &sql),
    };
    let results: Vec<Value> = rows.filter_map(Result::ok).collect();
    Json(json!({"query": q, "results": results})).into_response()
}

async fn profile(Query(params): Query<ProfileParams>) -> Response {
    let name = params.name.unwrap_or_default();
    Html(format!(
        "<html><head><title>Profile</title></head><body>\
         <h1>Profile</h1><p>Hello, {name}</p></body></html>"
    ))
    .into_response()
}

async fn user_by_id(State(state): State<AppState>, Path(id): Path<i64>) -> Response {
    let conn = state.db.lock().expect("db mutex");
    let result = conn.query_row(
        "SELECT id, name, role, email FROM users WHERE id = ?1",
        [id],
        |row| {
            Ok(json!({
                "id": row.get::<_, i64>(0)?,
                "name": row.get::<_, String>(1)?,
                "role": row.get::<_, String>(2)?,
                "email": row.get::<_, String>(3)?,
            }))
        },
    );
    match result {
        Ok(user) => Json(user).into_response(),
        Err(_) => (StatusCode::NOT_FOUND, "user not found").into_response(),
    }
}

async fn debug_env(State(state): State<AppState>) -> Json<Value> {
    Json(json!({
        "ADMIN_TOKEN": state.admin_token.as_str(),
        "DEBUG": "true",
        "FLASK_ENV": "development",
        "DATABASE_URL": "sqlite:///tmp/vulnlab.db",
    }))
}

async fn fetch(Query(params): Query<FetchParams>) -> Response {
    let Some(url) = params.url.filter(|url| !url.is_empty()) else {
        return (StatusCode::BAD_REQUEST, "missing url").into_response();
    };
    let client = match reqwest::Client::builder()
        .timeout(Duration::from_secs(5))
        .build()
    {
        Ok(client) => client,
        Err(error) => {
            return (StatusCode::INTERNAL_SERVER_ERROR, error.to_string()).into_response()
        }
    };
    match client.get(&url).send().await {
        Ok(response) => {
            let status = response.status();
            let text = response.text().await.unwrap_or_default();
            (
                StatusCode::from_u16(status.as_u16()).unwrap_or(StatusCode::BAD_GATEWAY),
                text,
            )
                .into_response()
        }
        Err(error) => (StatusCode::BAD_GATEWAY, format!("fetch failed: {error}")).into_response(),
    }
}

async fn login(State(state): State<AppState>, Form(form): Form<LoginForm>) -> Response {
    let username = form.username.unwrap_or_default();
    let password = form.password.unwrap_or_default();
    if username == "admin" && password == "admin" {
        Json(json!({
            "token": state.admin_token.as_str(),
            "role": "admin",
            "message": "welcome"
        }))
        .into_response()
    } else {
        (StatusCode::UNAUTHORIZED, "invalid credentials").into_response()
    }
}

async fn jwt_login(Form(form): Form<LoginForm>) -> Response {
    let username = form.username.unwrap_or_default();
    let password = form.password.unwrap_or_default();
    let role = match (username.as_str(), password.as_str()) {
        ("admin", "admin") => "admin",
        ("alice", "alice") => "user",
        _ => return (StatusCode::UNAUTHORIZED, "invalid credentials").into_response(),
    };
    let token = issue_jwt(&username, role);
    Json(json!({"token": token, "role": role, "message": "welcome"})).into_response()
}

async fn jwt_me(headers: HeaderMap) -> Response {
    let Some(token) = bearer(&headers) else {
        return (StatusCode::UNAUTHORIZED, "missing token").into_response();
    };
    match verify_jwt(token) {
        Some(payload) => Json(json!({"profile": payload})).into_response(),
        None => (StatusCode::UNAUTHORIZED, "invalid token").into_response(),
    }
}

async fn jwt_admin(headers: HeaderMap) -> Response {
    let Some(token) = bearer(&headers) else {
        return (StatusCode::UNAUTHORIZED, "missing token").into_response();
    };
    match verify_jwt(token) {
        Some(payload) if payload.get("role").and_then(Value::as_str) == Some("admin") => {
            Json(json!({
                "flag": "jwt-admin-ok",
                "username": payload.get("sub").and_then(Value::as_str).unwrap_or(""),
                "role": "admin",
            }))
            .into_response()
        }
        _ => (StatusCode::UNAUTHORIZED, "not an admin token").into_response(),
    }
}

fn bearer(headers: &HeaderMap) -> Option<&str> {
    headers
        .get("authorization")
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.strip_prefix("Bearer "))
}

const JWT_SECRET: &[u8] = b"secret";

fn issue_jwt(subject: &str, role: &str) -> String {
    let header = json!({"alg": "HS256", "typ": "JWT"});
    let payload = json!({"sub": subject, "role": role, "iss": "vulnlab"});
    let header = b64url(header.to_string().as_bytes());
    let payload = b64url(payload.to_string().as_bytes());
    let signing_input = format!("{header}.{payload}");
    let signature = sign_hs256(signing_input.as_bytes(), JWT_SECRET);
    format!("{signing_input}.{signature}")
}

fn verify_jwt(token: &str) -> Option<Value> {
    let mut parts = token.split('.');
    let header_b64 = parts.next()?;
    let payload_b64 = parts.next()?;
    let signature = parts.next()?;
    let header_bytes = b64url_decode(header_b64)?;
    let header: Value = serde_json::from_slice(&header_bytes).ok()?;
    let algorithm = header.get("alg").and_then(Value::as_str).unwrap_or("");
    let payload_bytes = b64url_decode(payload_b64)?;
    let payload: Value = serde_json::from_slice(&payload_bytes).ok()?;
    match algorithm {
        // Deliberate vulnerability: the server accepts unsigned tokens.
        "none" => Some(payload),
        "HS256" => {
            let expected = sign_hs256(format!("{header_b64}.{payload_b64}").as_bytes(), JWT_SECRET);
            if signature == expected {
                Some(payload)
            } else {
                None
            }
        }
        _ => None,
    }
}

fn sign_hs256(data: &[u8], key: &[u8]) -> String {
    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(key).expect("hmac key");
    mac.update(data);
    b64url(&mac.finalize().into_bytes())
}

fn b64url(data: &[u8]) -> String {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(data)
}

fn b64url_decode(data: &str) -> Option<Vec<u8>> {
    base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(data)
        .ok()
}

async fn api_me(State(state): State<AppState>, headers: HeaderMap) -> Response {
    let bearer = headers
        .get("authorization")
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.strip_prefix("Bearer "))
        .unwrap_or("");
    let token_header = headers
        .get("x-admin-token")
        .and_then(|value| value.to_str().ok())
        .unwrap_or("");
    if bearer == state.admin_token.as_str() || token_header == state.admin_token.as_str() {
        Json(json!({"username": "admin", "role": "admin", "email": "admin@example.test"}))
            .into_response()
    } else {
        (StatusCode::UNAUTHORIZED, "missing or invalid token").into_response()
    }
}

async fn redirect(Query(params): Query<RedirectParams>) -> Response {
    let next = params.next.unwrap_or_else(|| "/".to_string());
    Redirect::to(&next).into_response()
}

async fn internal_status() -> Json<Value> {
    Json(json!({
        "status": "internal-ok",
        "build": "vulnlab-0.1",
        "environment": "lab",
        "note": "this endpoint is intentionally unlinked"
    }))
}

async fn admin_export(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(params): Query<ExportParams>,
) -> Response {
    let provided = headers
        .get("x-admin-token")
        .and_then(|value| value.to_str().ok())
        .unwrap_or("");
    if provided != state.admin_token.as_str() {
        return (StatusCode::UNAUTHORIZED, "missing or invalid admin token").into_response();
    }
    let file = params.file.unwrap_or_else(|| "README.txt".to_string());
    // Intentionally vulnerable: the file parameter is interpolated into a shell.
    let output = if cfg!(windows) {
        Command::new("cmd")
            .args(["/C", &format!("type {file}")])
            .output()
    } else {
        Command::new("sh")
            .args(["-c", &format!("cat {file}")])
            .output()
    };
    match output {
        Ok(output) => {
            let stdout = String::from_utf8_lossy(&output.stdout).to_string();
            let stderr = String::from_utf8_lossy(&output.stderr).to_string();
            let body = format!(
                "status={:?}\nstdout:\n{stdout}\nstderr:\n{stderr}",
                output.status.code()
            );
            (StatusCode::OK, body).into_response()
        }
        Err(error) => (StatusCode::INTERNAL_SERVER_ERROR, error.to_string()).into_response(),
    }
}

async fn checkout(State(state): State<AppState>, Form(form): Form<CheckoutForm>) -> Response {
    let coupon = form.coupon.unwrap_or_default();
    let qty = form.qty.unwrap_or(1).max(1) as i64;
    if coupon == "SAVE10" && state.race.coupon_uses.load(Ordering::Relaxed) >= 1 {
        return (StatusCode::CONFLICT, "coupon already used").into_response();
    }
    // Deliberate TOCTOU window. The check above and the increment below are
    // not atomic, which is exactly the class of bug the race engine detects.
    tokio::time::sleep(Duration::from_millis(80)).await;
    let mut discount = 0_i64;
    if coupon == "SAVE10" {
        state.race.coupon_uses.fetch_add(1, Ordering::Relaxed);
        discount = 10;
    }
    let charged = (10 * qty) - discount;
    state.race.balance.fetch_sub(charged, Ordering::Relaxed);
    let order = state.race.orders.fetch_add(1, Ordering::Relaxed) + 1;
    Json(json!({
        "order": order,
        "charged": charged,
        "coupon": coupon,
        "status": "paid",
    }))
    .into_response()
}

async fn checkout_state(State(state): State<AppState>) -> Json<Value> {
    Json(json!({
        "coupon_uses": state.race.coupon_uses.load(Ordering::Relaxed),
        "orders": state.race.orders.load(Ordering::Relaxed),
        "balance": state.race.balance.load(Ordering::Relaxed),
    }))
}

async fn checkout_reset(State(state): State<AppState>) -> Json<Value> {
    state.race.coupon_uses.store(0, Ordering::Relaxed);
    state.race.orders.store(0, Ordering::Relaxed);
    state.race.balance.store(100, Ordering::Relaxed);
    Json(json!({"reset": true}))
}

async fn cart_add(State(state): State<AppState>, Form(form): Form<CartAddForm>) -> Response {
    if state.cart.paid.load(Ordering::Relaxed) > 0 {
        return (StatusCode::CONFLICT, "cart already paid").into_response();
    }
    let price = form.price.unwrap_or(10).max(0);
    let qty = form.qty.unwrap_or(1).max(1);
    state.cart.items.fetch_add(qty, Ordering::Relaxed);
    state
        .cart
        .total
        .fetch_add(price * qty as i64, Ordering::Relaxed);
    Json(json!({"items": state.cart.items.load(Ordering::Relaxed), "total": state.cart.total.load(Ordering::Relaxed)})).into_response()
}

async fn cart_coupon(State(state): State<AppState>, Form(form): Form<CouponForm>) -> Response {
    let code = form.code.unwrap_or_default();
    if code == "SAVE10" {
        if state.cart.coupon_uses.load(Ordering::Relaxed) >= 1 {
            return (StatusCode::CONFLICT, "coupon already used").into_response();
        }
        state.cart.coupon_uses.fetch_add(1, Ordering::Relaxed);
        // Deliberate logic bug: coupon can be applied to an empty cart.
        state.cart.total.fetch_sub(10, Ordering::Relaxed);
    }
    Json(json!({"coupon": code, "total": state.cart.total.load(Ordering::Relaxed)})).into_response()
}

async fn cart_pay(State(state): State<AppState>) -> Response {
    if state.cart.paid.load(Ordering::Relaxed) >= 1 {
        return (StatusCode::CONFLICT, "already paid").into_response();
    }
    if state.cart.items.load(Ordering::Relaxed) == 0 {
        state.cart.paid_without_items.store(1, Ordering::Relaxed);
    }
    state.cart.paid.store(1, Ordering::Relaxed);
    state.cart.orders.fetch_add(1, Ordering::Relaxed);
    Json(json!({"paid": true, "total": state.cart.total.load(Ordering::Relaxed)})).into_response()
}

async fn cart_state(State(state): State<AppState>) -> Json<Value> {
    Json(json!({
        "items": state.cart.items.load(Ordering::Relaxed),
        "total": state.cart.total.load(Ordering::Relaxed),
        "paid": state.cart.paid.load(Ordering::Relaxed),
        "orders": state.cart.orders.load(Ordering::Relaxed),
        "coupon_uses": state.cart.coupon_uses.load(Ordering::Relaxed),
        "paid_without_items": state.cart.paid_without_items.load(Ordering::Relaxed),
    }))
}

async fn cart_reset(State(state): State<AppState>) -> Json<Value> {
    state.cart.items.store(0, Ordering::Relaxed);
    state.cart.total.store(0, Ordering::Relaxed);
    state.cart.paid.store(0, Ordering::Relaxed);
    state.cart.orders.store(0, Ordering::Relaxed);
    state.cart.coupon_uses.store(0, Ordering::Relaxed);
    state.cart.paid_without_items.store(0, Ordering::Relaxed);
    Json(json!({"reset": true}))
}

fn sql_error(error: rusqlite::Error, sql: &str) -> Response {
    (
        StatusCode::INTERNAL_SERVER_ERROR,
        format!("SQL error: {error}\nquery: {sql}"),
    )
        .into_response()
}

fn text_response(body: &str, content_type: &str) -> Response {
    let mut response = body.to_string().into_response();
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_str(content_type).expect("header"),
    );
    response
}
