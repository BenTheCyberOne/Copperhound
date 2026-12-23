//! A flood of sign-ins is refused at once instead of filling the thread pool
//! that searches and queries use. Alone in its file: it takes every place.

use axum::body::Body;
use axum::http::{Request, StatusCode};
use tower::ServiceExt;

#[tokio::test]
async fn a_full_sign_in_queue_answers_503() {
    let data = std::env::temp_dir().join(format!("ch-login-gate-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&data);
    let (st, _) = ch_server::state::AppState::new(data.clone(), None).unwrap();
    let app = ch_server::router(st);
    let post = |uri: &str, body: &str| app.clone().oneshot(Request::post(uri).body(Body::from(body.to_string())).unwrap());
    let v1 = r#"{"username": "nobody", "password": "x"}"#;
    let v2 = r#"{"username": "nobody", "secret": "x", "login_method": "secret"}"#;
    let held: Vec<_> = (0..ch_server::auth::LOGIN_QUEUE).map(|_| ch_server::auth::login_slot().ok().expect("free")).collect();
    assert_eq!(post("/api/v1/login", v1).await.unwrap().status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(post("/api/v2/login", v2).await.unwrap().status(), StatusCode::SERVICE_UNAVAILABLE);
    drop(held);
    assert_eq!(post("/api/v1/login", v1).await.unwrap().status(), StatusCode::UNAUTHORIZED);
    let _ = std::fs::remove_dir_all(&data);
}
