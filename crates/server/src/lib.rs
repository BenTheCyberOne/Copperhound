//! CopperHound server: REST API (`/api/v1`) plus the static web UI.
//!
//! One process, no external database: graphs are memory-mapped CopperHound
//! stores in `<data>/graphs`, uploads in `<data>/uploads`, operator marks in
//! `<data>/marks.json`. An ingest job rebuilds the graph from all uploads and
//! hot-swaps it without downtime.

pub mod alerts;
pub mod analysis;
pub mod api;
pub mod audit;
pub mod auth;
pub mod backup;
pub mod agent;
pub mod collectors;
pub mod compat;
pub mod dbadmin;
pub mod detection;
pub mod env;
pub mod extensions;
pub mod fixlist;
pub mod ha;
pub mod hmac_auth;
pub mod kindstyle;
pub mod entracollect;
pub mod ldapcollect;
pub mod posture;
pub mod probe;
pub mod costs;
pub mod mcp;
pub mod mfa;
pub mod network;
pub mod notify;
pub mod openapi;
pub mod proxy;
pub mod quality;
pub mod retention;
pub mod updates;
pub mod rfc3339;
pub mod risk;
pub mod saml;
pub mod scim;
pub mod samlxml;
pub mod schedule;
pub mod siem;
pub mod sso;
pub mod state;
pub mod tickets;
pub mod tls;
pub mod users;
pub mod view;
pub mod history;
pub mod identity;
pub mod watch;
pub mod web;
pub mod zonereview;

use anyhow::{Context, Result};
use axum::extract::DefaultBodyLimit;
use axum::routing::{delete, get, post};
use axum::Router;
use state::AppState;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use tower_http::compression::CompressionLayer;
use tower_http::services::{ServeDir, ServeFile};
use tower_http::trace::TraceLayer;
use web::WebUi;

pub struct ServerConfig {
    pub listen: SocketAddr,
    pub data_dir: PathBuf,
    /// Directory with a built web UI, used instead of the built-in one.
    pub web_dir: Option<PathBuf>,
}

pub fn router(st: Arc<AppState>) -> Router {
    let authed = Router::new()
        .route("/logout", post(api::logout))
        .route("/me", get(users::me))
        .route("/me/password", axum::routing::put(users::change_password))
        .route("/me/mfa", get(users::mfa_status))
        .route("/me/mfa/setup", post(users::mfa_setup))
        .route("/me/mfa/enable", post(users::mfa_enable))
        .route("/me/mfa/disable", post(users::mfa_disable))
        .route("/me/tokens", get(users::list_my_tokens).post(users::create_my_token))
        .route("/me/tokens/{id}", delete(users::delete_my_token))
        .route("/me/fixlist", get(fixlist::get).put(fixlist::put).layer(DefaultBodyLimit::max(fixlist::MAX_BYTES + 4096)))
        .route("/users", get(users::list_users).post(users::create_user))
        .route("/users/{name}", axum::routing::put(users::update_user).delete(users::delete_user))
        .route("/users/{name}/tokens/{id}", delete(users::revoke_user_token))
        .route("/users/{name}/mfa", delete(users::reset_user_mfa))
        .route("/audit", get(users::audit))
        .route("/settings", get(watch::get_settings).put(watch::put_settings))
        .route("/updates", get(updates::status))
        .route("/updates/check", post(updates::check_now))
        .route("/stats", get(api::stats))
        .route("/search", get(api::search))
        .route("/nodes", get(api::nodes_batch))
        .route("/nodes/resolve", post(api::resolve_nodes))
        .route("/nodes/filter", post(api::filter_nodes))
        .route("/columns", get(api::columns))
        .route("/subgraph", post(api::subgraph))
        .route("/nodes/{id}", get(api::node))
        .route("/nodes/{id}/edges", get(api::node_edges))
        .route("/nodes/{id}/marks", post(api::mark))
        .route("/nodes/{id}/risk", get(identity::one))
        .route("/identities", get(identity::list))
        .route("/detection", get(detection::get))
        .route("/detection/coverage", axum::routing::put(detection::put).delete(detection::delete))
        .route("/detection/export", get(detection::export))
        .route("/mcp", post(mcp::post).get(mcp::not_allowed))
        .route("/path", post(api::path))
        .route("/tier0", get(api::tier0))
        .route("/query", post(api::query))
        .route("/query/{id}", delete(api::cancel_query))
        .route("/query/compare", post(history::compare))
        .route("/history/graphs", get(history::graphs))
        .route("/queries", get(api::queries))
        .route("/saved-queries", get(api::list_saved).post(api::create_saved))
        .route("/saved-queries/{id}", axum::routing::put(api::update_saved).delete(api::delete_saved))
        .route("/findings", get(analysis::findings))
        .route("/findings-involving", get(analysis::findings_involving))
        .route("/zones/membership", post(analysis::zone_membership))
        .route("/findings/{id}", get(analysis::finding))
        .route("/simulate", post(analysis::simulate_api))
        .route("/remediation-plan", post(analysis::plan_api))
        .route("/zones", get(analysis::list_zones).post(analysis::create_zone))
        .route("/zones/{id}", axum::routing::put(analysis::update_zone).delete(analysis::delete_zone))
        .route("/zones/{id}/members", get(analysis::zone_members_api))
        .route("/zones/{id}/weight", axum::routing::put(analysis::set_zone_weight))
        .route("/zones/{id}/objects", post(analysis::zone_objects))
        .route("/zones/{id}/review", get(zonereview::get_review).post(zonereview::post_review))
        .route("/zones/{id}/exposure", get(analysis::zone_exposure))
        .route("/zones/{id}/levers", get(analysis::zone_levers))
        .route("/network", get(network::get_network).put(network::put_network).delete(network::delete_network))
        .route("/network/exposure", get(network::network_exposure))
        .route("/report", get(analysis::report))
        .route("/posture", get(analysis::posture))
        .route("/posture/diff", get(analysis::posture_diff))
        .route("/pqc", get(analysis::pqc))
        .route("/tiers", get(analysis::tiers))
        .route("/compliance", get(analysis::compliance))
        .route("/posture/{id}", delete(analysis::delete_snapshot))
        .route("/edge-kinds", get(api::edge_kinds))
        .route("/edges/composition", get(api::edge_composition))
        .route("/edges/session", get(api::edge_session))
        .route("/path-costs", get(costs::get_costs).put(costs::put_costs))
        .route("/tier0/cheapest", get(costs::cheapest))
        .route("/database/clear", post(dbadmin::clear))
        .route("/database/demo", post(dbadmin::demo))
        .route("/backup", get(backup::backup))
        .route("/restore", post(backup::restore).layer(DefaultBodyLimit::disable()))
        .route("/quality", get(quality::quality))
        .route("/kind-styles", get(kindstyle::get_styles).put(kindstyle::put_styles))
        .route("/extensions", get(extensions::list).put(extensions::put))
        .route("/extensions/{name}", get(extensions::get_one).delete(extensions::delete))
        .route("/environments", get(analysis::environments))
        .route("/retention", get(retention::preview))
        .route("/retention/run", post(retention::run_now))
        .route("/scim", get(scim::get_config).put(scim::put_config))
        .route("/scim/token", post(scim::new_token))
        .route("/collectors", get(collectors::list).post(collectors::create))
        .route("/collectors/{id}", delete(collectors::delete))
        .route("/collect/ldap", get(ldapcollect::list).put(ldapcollect::upsert))
        .route("/collect/ldap/{id}", delete(ldapcollect::remove))
        .route("/collect/ldap/{id}/run", post(ldapcollect::run_now))
        .route("/collect/ldap/{id}/test", post(ldapcollect::test))
        .route("/collect/entra", get(entracollect::list).put(entracollect::upsert))
        .route("/collect/entra/{id}", delete(entracollect::remove))
        .route("/collect/entra/{id}/run", post(entracollect::run_now))
        .route("/collect/entra/{id}/test", post(entracollect::test))
        .route("/findings/accepted", get(risk::list))
        .route("/findings/{id}/history", get(analysis::finding_history))
        .route("/findings/{id}/acceptance", axum::routing::put(risk::accept).delete(risk::revoke))
        .route("/node-kinds", get(api::node_kinds))
        .route("/upload", post(api::upload).layer(DefaultBodyLimit::disable()))
        .route("/agent/targets", get(agent::targets))
        .route("/agent/upload", post(agent::upload).layer(DefaultBodyLimit::disable()))
        .route("/uploads", get(api::list_uploads))
        .route("/sources", get(api::sources))
        .route("/uploads/{name}", delete(api::delete_upload))
        .route("/ingest", post(api::start_ingest))
        .route("/jobs", get(api::jobs))
        .route("/jobs/{id}", get(api::job))
        // Notifications, scheduled reports and change alerts (notify.rs, schedule.rs, alerts.rs).
        .route("/notify/channels", get(notify::get_channels).put(notify::put_channels))
        .route("/notify/channels/{id}/test", post(notify::test_channel))
        // Remediation hand-off (tickets.rs).
        .route("/remediation/commands", post(tickets::commands))
        .route("/tickets", get(tickets::list).post(tickets::create))
        .route("/tickets/targets", get(tickets::get_targets).put(tickets::put_targets))
        .route("/tickets/targets/{id}/test", post(tickets::test_target))
        .route("/schedules", get(schedule::list).post(schedule::create))
        .route("/schedules/{id}", axum::routing::put(schedule::update).delete(schedule::remove))
        .route("/schedules/{id}/run", post(schedule::run_now))
        .route("/alerts/rules", get(alerts::get_rules).put(alerts::put_rules))
        .route("/alerts", get(alerts::history))
        // SIEM export (siem.rs).
        .route("/siem", get(siem::get_config).put(siem::put_config))
        .route("/siem/events", get(siem::events))
        .route("/siem/destinations/{id}/test", post(siem::test_dest))
        .route("/siem/destinations/{id}/skip", post(siem::skip_dest))
        .merge(sso::admin_routes())
        .merge(saml::admin_routes())
        .route_layer(axum::middleware::from_fn_with_state(st.clone(), api::require_auth));
    let api = Router::new()
        .route("/health", get(api::health))
        .route("/ready", get(api::ready))
        .route("/login", post(api::login))
        .route("/openapi.json", get(openapi::serve))
        .merge(sso::public_routes())
        .merge(saml::public_routes())
        .merge(authed)
        .fallback(|| async { api::ApiError::new(axum::http::StatusCode::NOT_FOUND, "no such endpoint") });

    // BloodHound CE-compatible subset (compat.rs).
    let v2_authed = Router::new()
        .route("/file-upload", get(compat::list))
        .route("/file-upload/start", post(compat::start))
        .route("/file-upload/{id}", post(compat::upload_file).layer(DefaultBodyLimit::disable()))
        .route("/file-upload/{id}/end", post(compat::end))
        .route("/custom-nodes", post(kindstyle::bh_custom_nodes))
        .route("/extensions", axum::routing::put(extensions::bh_put))
        .route_layer(axum::middleware::from_fn_with_state(st.clone(), api::require_auth));
    let v2 = Router::new()
        .route("/login", post(compat::login))
        .merge(v2_authed)
        .fallback(|| async { api::ApiError::new(axum::http::StatusCode::NOT_FOUND, "no such endpoint") });

    let mut app = Router::new().nest("/api/v1", api).nest("/api/v2", v2).nest("/scim/v2", scim::routes(st.clone()));
    match &st.web {
        Some(WebUi::Dir(web)) => {
            let index = web.join("index.html");
            // `fallback` (not `not_found_service`) so client-side routes get 200 + index.html.
            app = app.fallback_service(ServeDir::new(web).fallback(ServeFile::new(index)));
        }
        Some(WebUi::BuiltIn) => app = app.fallback(web::builtin),
        None => {}
    }
    if st.web.is_some() {
        app = app.layer(axum::middleware::from_fn(web_cache_headers));
    }
    app.layer(axum::middleware::map_response(security_headers)).layer(CompressionLayer::new()).layer(TraceLayer::new_for_http()).with_state(st)
}

/// Browsers take responses as the type they are sent with, and only the app
/// itself may show them in a frame (clickjacking). A policy a handler set
/// itself (the HTML report) is kept and extended.
async fn security_headers(mut res: axum::response::Response) -> axum::response::Response {
    use axum::http::header::{HeaderValue, CONTENT_SECURITY_POLICY, X_CONTENT_TYPE_OPTIONS, X_FRAME_OPTIONS};
    let h = res.headers_mut();
    h.insert(X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    h.insert(X_FRAME_OPTIONS, HeaderValue::from_static("SAMEORIGIN"));
    let own = h.get(CONTENT_SECURITY_POLICY).and_then(|v| v.to_str().ok()).map(|v| format!("{v}; frame-ancestors 'self'"));
    let policy = own.and_then(|v| HeaderValue::from_str(&v).ok()).unwrap_or(HeaderValue::from_static("frame-ancestors 'self'"));
    h.insert(CONTENT_SECURITY_POLICY, policy);
    res
}

/// How long to wait after a failed `accept`: not at all when it was that one
/// connection, a second when the server is out of something (file handles),
/// which would fail again at once.
fn accept_pause(e: &std::io::Error) -> Option<std::time::Duration> {
    use std::io::ErrorKind::{ConnectionAborted, ConnectionRefused, ConnectionReset, Interrupted};
    (!matches!(e.kind(), ConnectionAborted | ConnectionRefused | ConnectionReset | Interrupted)).then_some(std::time::Duration::from_secs(1))
}

/// Cache rules for the web UI: build assets have content-hashed names, so they
/// can be cached for good; everything else (index.html, client-side routes)
/// is revalidated on every load, so an upgrade shows without a hard refresh.
/// API responses are left alone.
async fn web_cache_headers(req: axum::extract::Request, next: axum::middleware::Next) -> axum::response::Response {
    use axum::http::header::{HeaderValue, CACHE_CONTROL};
    let path = req.uri().path().to_owned();
    let mut res = next.run(req).await;
    if !path.starts_with("/api/") && !res.headers().contains_key(CACHE_CONTROL) {
        let v = if path.starts_with("/assets/") { "public, max-age=31536000, immutable" } else { "no-cache" };
        res.headers_mut().insert(CACHE_CONTROL, HeaderValue::from_static(v));
    }
    res
}

pub async fn serve(cfg: ServerConfig) -> Result<()> {
    proxy::from_env()?;
    // One active instance per data directory; others wait as standbys.
    let Some(_lock) = ha::acquire_or_wait(&cfg.data_dir, cfg.listen, shutdown_signal()).await? else {
        return Ok(());
    };
    let (st, generated) = AppState::new(cfg.data_dir.clone(), web::resolve(cfg.web_dir))?;
    if generated.is_some() {
        // Not the password itself: logs are kept and shipped elsewhere.
        let file = cfg.data_dir.join("admin_password");
        let file = std::path::absolute(&file).unwrap_or(file);
        tracing::info!("################################################################");
        tracing::info!("#  First start: sign in as 'admin' with the generated password in");
        tracing::info!("#  Initial admin password file: {}", file.display());
        tracing::info!("#  Docker: docker compose exec copperhound cat {}", file.display());
        tracing::info!("################################################################");
    }
    watch::spawn(&st);
    schedule::spawn(&st);
    ldapcollect::spawn(&st);
    entracollect::spawn(&st);
    retention::spawn(&st);
    updates::spawn(&st);
    siem::spawn(&st);
    {
        // Session expiry extensions reach disk within a minute.
        let st = st.clone();
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(std::time::Duration::from_secs(60)).await;
                st.auth.flush_sessions();
            }
        });
    }
    let st_for_exit = st.clone();
    if backup::take_ingest_marker(&cfg.data_dir) {
        match api::queue_ingest(&st, "restore") {
            Ok(id) => tracing::info!("rebuilding the graph from the restored uploads (job {id})"),
            Err(_) => tracing::warn!("could not queue the rebuild after restore (an ingest is already running)"),
        }
    }
    let tls = tls::from_env(&cfg.data_dir)?;
    let app = router(st);
    let listener = tokio::net::TcpListener::bind(cfg.listen)
        .await
        .with_context(|| format!("binding {}", cfg.listen))?;
    let Some(files) = tls else {
        tracing::info!("CopperHound listening on http://{}", cfg.listen);
        axum::serve(listener, app.into_make_service_with_connect_info::<SocketAddr>())
            .with_graceful_shutdown(shutdown_signal())
            .await?;
        st_for_exit.auth.persist_sessions();
        return Ok(());
    };
    let acceptor = Arc::new(tls::Reloading::new(files.clone())?);
    sso::TLS_ON.store(true, std::sync::atomic::Ordering::Relaxed);
    let app = app.layer(axum::middleware::map_response(|mut res: axum::response::Response| async move {
        res.headers_mut()
            .insert(axum::http::header::STRICT_TRANSPORT_SECURITY, axum::http::HeaderValue::from_static("max-age=31536000"));
        res
    }));
    tracing::info!("CopperHound listening on https://{} (certificate {})", cfg.listen, files.cert.display());
    let shutdown = shutdown_signal();
    tokio::pin!(shutdown);
    loop {
        tokio::select! {
            _ = &mut shutdown => break,
            r = listener.accept() => {
                let (tcp, addr) = match r {
                    Ok(x) => x,
                    Err(e) => {
                        if let Some(pause) = accept_pause(&e) {
                            tracing::error!("accepting a connection: {e}");
                            tokio::time::sleep(pause).await;
                        }
                        continue;
                    }
                };
                let acc = acceptor.acceptor();
                let app = app.clone();
                tokio::spawn(async move {
                    let Ok(Ok(stream)) = tokio::time::timeout(std::time::Duration::from_secs(10), acc.accept(tcp)).await else { return };
                    let svc = app.layer(axum::Extension(axum::extract::ConnectInfo(addr)));
                    let _ = hyper_util::server::conn::auto::Builder::new(hyper_util::rt::TokioExecutor::new())
                        .serve_connection_with_upgrades(hyper_util::rt::TokioIo::new(stream), hyper_util::service::TowerToHyperService::new(svc))
                        .await;
                });
            }
        }
    }
    st_for_exit.auth.persist_sessions();
    Ok(())
}

/// Ctrl-C, or SIGTERM on Unix (`docker stop`).
async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    #[cfg(unix)]
    let term = async {
        if let Ok(mut s) = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            s.recv().await;
        }
    };
    #[cfg(not(unix))]
    let term = std::future::pending::<()>();
    tokio::select! {
        _ = ctrl_c => {},
        _ = term => {},
    }
    tracing::info!("shutting down");
}

pub fn init_tracing() {
    use tracing_subscriber::EnvFilter;
    let _ = tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info,tower_http=warn")))
        .try_init();
}

#[cfg(test)]
mod tests {
    use std::io::{Error, ErrorKind};

    #[tokio::test]
    async fn pages_cannot_be_framed_and_policies_are_kept() {
        use axum::http::header::CONTENT_SECURITY_POLICY;
        let report = "default-src 'none'; style-src 'unsafe-inline'; img-src data:";
        for (own, want) in [(None, "frame-ancestors 'self'".to_string()), (Some(report), format!("{report}; frame-ancestors 'self'"))] {
            let mut r = axum::response::Response::new(axum::body::Body::empty());
            if let Some(p) = own {
                r.headers_mut().insert(CONTENT_SECURITY_POLICY, p.parse().unwrap());
            }
            let r = super::security_headers(r).await;
            assert_eq!(r.headers()[CONTENT_SECURITY_POLICY], want.as_str());
            assert_eq!((r.headers()["x-content-type-options"].as_bytes(), r.headers()["x-frame-options"].as_bytes()), (&b"nosniff"[..], &b"SAMEORIGIN"[..]));
        }
    }

    #[test]
    fn accept_errors_do_not_spin() {
        assert!(super::accept_pause(&Error::from(ErrorKind::ConnectionReset)).is_none());
        assert!(super::accept_pause(&Error::other("too many open files")).is_some());
    }
}
