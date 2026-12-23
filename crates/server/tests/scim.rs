//! SCIM 2.0 provisioning as Microsoft Entra ID and Okta drive it: token
//! auth, filters, create / adopt / conflicts, role capping, PATCH in both
//! shapes, deactivation ending sessions and tokens, rename, delete, linking
//! to the single sign-on identity on first sign-in, groups and discovery.

use axum::body::Body;
use axum::http::{header, Request, StatusCode};
use ch_server::auth::Role;
use ch_server::state::AppState;
use http_body_util::BodyExt;
use serde_json::{json, Value};
use tower::ServiceExt;

async fn call(app: &axum::Router, method: &str, uri: &str, t: &str, body: Value) -> (StatusCode, Value, String) {
    let mut b = Request::builder().method(method).uri(uri).header(header::CONTENT_TYPE, "application/scim+json");
    if !t.is_empty() {
        b = b.header(header::AUTHORIZATION, format!("Bearer {t}"));
    }
    let resp = app.clone().oneshot(b.body(Body::from(if body.is_null() { String::new() } else { body.to_string() })).unwrap()).await.unwrap();
    let s = resp.status();
    let ct = resp.headers().get(header::CONTENT_TYPE).and_then(|v| v.to_str().ok()).unwrap_or("").to_string();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    (s, serde_json::from_slice(&bytes).unwrap_or(Value::Null), ct)
}

fn user(name: &str, ext: &str, roles: Value) -> Value {
    json!({"schemas": ["urn:ietf:params:scim:schemas:core:2.0:User"], "userName": name, "externalId": ext, "active": true,
           "displayName": name, "name": {"givenName": "A", "familyName": "B"}, "emails": [{"value": name, "primary": true}], "roles": roles})
}

fn patch(ops: Value) -> Value {
    json!({"schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"], "Operations": ops})
}

#[tokio::test(flavor = "multi_thread")]
async fn scim_provisioning() {
    let data = std::env::temp_dir().join(format!("ch-server-scim-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&data);
    std::env::set_var("COPPERHOUND_ADMIN_PASSWORD", "test-password");
    let (st, _) = AppState::new(data.clone(), None).unwrap();
    let app = ch_server::router(st.clone());
    let (_, v, _) = call(&app, "POST", "/api/v1/login", "", json!({"username": "admin", "password": "test-password"})).await;
    let a = v["token"].as_str().unwrap().to_string();
    let a = a.as_str();

    // Off by default.
    let (s, v, ct) = call(&app, "GET", "/scim/v2/Users", "anything", Value::Null).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED, "{v}");
    assert!(ct.starts_with("application/scim+json") && v["schemas"][0].as_str().unwrap().ends_with(":Error"));

    // Admin config; viewers are refused.
    let (s, _, _) = call(&app, "POST", "/api/v1/users", a, json!({"username": "v", "password": "Viewer-password-1", "role": "viewer"})).await;
    assert_eq!(s, StatusCode::OK);
    let (_, lv, _) = call(&app, "POST", "/api/v1/login", "", json!({"username": "v", "password": "Viewer-password-1"})).await;
    assert_eq!(call(&app, "GET", "/api/v1/scim", lv["token"].as_str().unwrap(), Value::Null).await.0, StatusCode::FORBIDDEN);
    let (s, _, _) = call(&app, "PUT", "/api/v1/scim", a, json!({"enabled": true, "default_role": "admin"})).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "default role is viewer or analyst");
    let (s, v, _) = call(&app, "PUT", "/api/v1/scim", a, json!({"enabled": true, "default_role": "viewer"})).await;
    assert_eq!((s, v["token_set"].clone()), (StatusCode::OK, json!(false)));
    let (_, v, _) = call(&app, "POST", "/api/v1/scim/token", a, Value::Null).await;
    let tok = v["token"].as_str().unwrap().to_string();
    let t = tok.as_str();
    assert!(t.starts_with("chscim_"));
    let (_, cfg, _) = call(&app, "GET", "/api/v1/scim", a, Value::Null).await;
    assert!(cfg.get("token").is_none() && cfg["token_set"] == true, "{cfg}");
    assert_eq!(call(&app, "GET", "/scim/v2/Users", "chscim_wrong", Value::Null).await.0, StatusCode::UNAUTHORIZED);
    assert_eq!(call(&app, "GET", "/scim/v2/Users", a, Value::Null).await.0, StatusCode::UNAUTHORIZED, "session tokens are not SCIM tokens");

    // Discovery and groups.
    let (s, v, _) = call(&app, "GET", "/scim/v2/ServiceProviderConfig", t, Value::Null).await;
    assert_eq!((s, v["patch"]["supported"].clone()), (StatusCode::OK, json!(true)));
    let (_, v, _) = call(&app, "GET", "/scim/v2/Groups?filter=displayName%20eq%20%22Admins%22", t, Value::Null).await;
    assert_eq!(v["totalResults"], 0);
    assert_eq!(call(&app, "POST", "/scim/v2/Groups", t, json!({"displayName": "x"})).await.0, StatusCode::NOT_IMPLEMENTED);

    // Entra checks for the user before creating it.
    let q = "/scim/v2/Users?filter=userName%20eq%20%22alice%40corp.example%22";
    let (s, v, _) = call(&app, "GET", q, t, Value::Null).await;
    assert_eq!((s, v["totalResults"].clone(), v["Resources"].clone()), (StatusCode::OK, json!(0), json!([])));
    let (s, v, _) = call(&app, "POST", "/scim/v2/Users", t, user("alice@corp.example", "oid-1", json!([{"value": "admin", "primary": true}]))).await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    let id = v["id"].as_str().unwrap().to_string();
    assert_eq!(v["roles"][0]["value"], "analyst", "admin is capped unless allowed");
    assert_eq!((v["active"].clone(), v["externalId"].clone()), (json!(true), json!("oid-1")));
    let (_, v, _) = call(&app, "GET", q, t, Value::Null).await;
    assert_eq!(v["Resources"][0]["id"], json!(id));
    let (_, v, _) = call(&app, "GET", "/scim/v2/Users?filter=externalId%20eq%20%22oid-1%22", t, Value::Null).await;
    assert_eq!(v["totalResults"], 1);
    let (s, v, _) = call(&app, "GET", "/scim/v2/Users?filter=emails%20co%20%22x%22", t, Value::Null).await;
    assert_eq!((s, v["scimType"].clone()), (StatusCode::BAD_REQUEST, json!("invalidFilter")));

    // Conflicts: the same name again, and a local account.
    let (s, v, _) = call(&app, "POST", "/scim/v2/Users", t, user("ALICE@corp.example", "oid-x", json!([]))).await;
    assert_eq!((s, v["scimType"].clone()), (StatusCode::CONFLICT, json!("uniqueness")));
    let (s, _, _) = call(&app, "POST", "/scim/v2/Users", t, user("admin", "oid-2", json!([]))).await;
    assert_eq!(s, StatusCode::CONFLICT, "local accounts are never taken over");
    let (_, v, _) = call(&app, "GET", "/scim/v2/Users", t, Value::Null).await;
    assert_eq!(v["totalResults"], 1, "SCIM lists only its own accounts: {v}");
    // An existing single sign-on account is adopted, with its fix list, in any letter case.
    st.auth.upsert_oidc_user("https://idp.example", "sub-eve", "Eve@corp.example", Role::Viewer).unwrap();
    let (eve, _) = st.auth.start_session("Eve@corp.example").unwrap();
    assert_eq!(call(&app, "PUT", "/api/v1/me/fixlist", &eve, json!({"kinds": ["AdminTo"]})).await.0, StatusCode::OK);
    // A save that does not build on the stored list is refused; one without revisions replaces it.
    for (body, want) in [
        (json!({"revs": ["a"]}), StatusCode::OK),
        (json!({"revs": ["a", "b"]}), StatusCode::OK),
        (json!({"revs": ["a", "c"]}), StatusCode::CONFLICT),
        (json!({"revs": []}), StatusCode::CONFLICT),
        (json!({"revs": ["a", "b", "c"]}), StatusCode::OK),
        (json!({"kinds": ["AdminTo"]}), StatusCode::OK),
    ] {
        assert_eq!(call(&app, "PUT", "/api/v1/me/fixlist", &eve, body.clone()).await.0, want, "{body}");
    }
    let (s, v, _) = call(&app, "POST", "/scim/v2/Users", t, user("eve@corp.example", "oid-9", json!([]))).await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    assert_eq!(call(&app, "GET", "/api/v1/me/fixlist", &eve, Value::Null).await.1, json!({"kinds": ["AdminTo"]}));
    assert_eq!(call(&app, "DELETE", &format!("/scim/v2/Users/{}", v["id"].as_str().unwrap()), t, Value::Null).await.0, StatusCode::NO_CONTENT);
    // Not one whose name is an e-mail address nobody verified.
    st.auth.upsert_sso_user("https://idp.example", "sub-sam", "sam@corp.example", Role::Viewer, false).unwrap();
    assert_eq!(call(&app, "POST", "/scim/v2/Users", t, user("sam@corp.example", "oid-7", json!([]))).await.0, StatusCode::CONFLICT);
    st.auth.upsert_sso_user("https://idp.example", "sub-sam", "sam@corp.example", Role::Viewer, true).unwrap();
    let (s, v, _) = call(&app, "POST", "/scim/v2/Users", t, user("sam@corp.example", "oid-7", json!([]))).await;
    assert_eq!(s, StatusCode::CREATED, "verified since: {v}");
    assert_eq!(call(&app, "DELETE", &format!("/scim/v2/Users/{}", v["id"].as_str().unwrap()), t, Value::Null).await.0, StatusCode::NO_CONTENT);
    st.auth.upsert_oidc_user("https://idp.example", "sub-bob", "bob@corp.example", Role::Viewer).unwrap();
    let (s, v, _) = call(&app, "POST", "/scim/v2/Users", t, user("bob@corp.example", "oid-3", json!([]))).await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    let bob = v["id"].as_str().unwrap().to_string();

    // Admins can limit the account before its first sign-in; it then links to the SSO identity.
    let (s, _, _) = call(&app, "PUT", "/api/v1/users/alice@corp.example", a, json!({"environments": ["S-1-5-21-1-2-3"]})).await;
    assert_eq!(s, StatusCode::OK);
    let (_, users, _) = call(&app, "GET", "/api/v1/users", a, Value::Null).await;
    let row = users["users"].as_array().unwrap().iter().find(|u| u["username"] == "alice@corp.example").unwrap().clone();
    assert_eq!((row["source"].clone(), row["scim"].clone()), (json!("oidc"), json!(true)));
    assert!(st.auth.upsert_sso_user("https://idp.example", "sub-eve2", "alice@corp.example", Role::Admin, false).is_err(), "not by an unverified e-mail address");
    let linked = st.auth.upsert_oidc_user("https://idp.example", "sub-alice", "alice@corp.example", Role::Analyst).unwrap();
    assert_eq!((linked.scim_id.as_deref(), linked.environments.len()), (Some(id.as_str()), 1));
    assert!(st.auth.upsert_oidc_user("https://idp.example", "sub-mallory", "alice@corp.example", Role::Admin).is_err(), "only the first identity links");
    let (session, _) = st.auth.start_session("alice@corp.example").unwrap();
    let (tok_s, tok, _) = call(&app, "POST", "/api/v1/me/tokens", &session, json!({"name": "ci"})).await;
    assert_eq!(tok_s, StatusCode::OK, "{tok}");
    let api_token = tok["token"].as_str().unwrap().to_string();
    assert_eq!(call(&app, "GET", "/api/v1/me", &session, Value::Null).await.0, StatusCode::OK);

    // Entra-style deactivation: string booleans, capitalised op.
    let (s, v, _) = call(&app, "PATCH", &format!("/scim/v2/Users/{id}"), t, patch(json!([{"op": "Replace", "path": "active", "value": "False"}]))).await;
    assert_eq!((s, v["active"].clone()), (StatusCode::OK, json!(false)), "{v}");
    assert_eq!(call(&app, "GET", "/api/v1/me", &session, Value::Null).await.0, StatusCode::UNAUTHORIZED, "session ended");
    assert_eq!(call(&app, "GET", "/api/v1/me", &api_token, Value::Null).await.0, StatusCode::UNAUTHORIZED, "tokens stop working");
    assert!(st.auth.upsert_oidc_user("https://idp.example", "sub-alice", "alice@corp.example", Role::Analyst).is_err(), "no sign-in while inactive");
    // Okta-style: no path, attribute object.
    let (_, v, _) = call(&app, "PATCH", &format!("/scim/v2/Users/{id}"), t, patch(json!([{"op": "replace", "value": {"active": true, "displayName": "Alice A"}}]))).await;
    assert_eq!((v["active"].clone(), v["displayName"].clone()), (json!(true), json!("Alice A")));
    assert_eq!(call(&app, "GET", "/api/v1/me", &api_token, Value::Null).await.0, StatusCode::OK, "reactivated");
    assert_eq!(call(&app, "GET", "/api/v1/me", &session, Value::Null).await.0, StatusCode::UNAUTHORIZED, "sessions ended by deactivation stay ended");
    let (s, _, _) = call(&app, "PATCH", &format!("/scim/v2/Users/{id}"), t, json!({"Operations": []})).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "PatchOp schema required");
    let (s, v, _) = call(&app, "PATCH", &format!("/scim/v2/Users/{id}"), t, patch(json!([{"op": "replace", "path": "active", "value": "maybe"}]))).await;
    assert_eq!((s, v["scimType"].clone()), (StatusCode::BAD_REQUEST, json!("invalidValue")));
    // A request with one bad value changes nothing.
    let (sess, _) = st.auth.start_session("alice@corp.example").unwrap();
    let ops = json!([{"op": "replace", "path": "userName", "value": "renamed@corp.example"}, {"op": "replace", "path": "active", "value": "maybe"}]);
    let (s, _, _) = call(&app, "PATCH", &format!("/scim/v2/Users/{id}"), t, patch(ops)).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    let mut body = user("renamed@corp.example", "oid-1", json!([]));
    body["active"] = json!("maybe");
    let (s, _, _) = call(&app, "PUT", &format!("/scim/v2/Users/{id}"), t, body).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    let (_, v, _) = call(&app, "GET", &format!("/scim/v2/Users/{id}"), t, Value::Null).await;
    assert_eq!(v["userName"], "alice@corp.example", "{v}");
    assert_eq!(call(&app, "GET", "/api/v1/me", &sess, Value::Null).await.0, StatusCode::OK, "session kept");

    // A renamed account keeps its fix list; a later account of the old name starts without one.
    let (s, v, _) = call(&app, "POST", "/scim/v2/Users", t, user("jsmith@corp.example", "oid-9", json!([]))).await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    let js = v["id"].as_str().unwrap().to_string();
    let (sess, _) = st.auth.start_session("jsmith@corp.example").unwrap();
    assert_eq!(call(&app, "PUT", "/api/v1/me/fixlist", &sess, json!({"nodes": ["DC01"]})).await.0, StatusCode::OK);
    let (s, v, _) = call(&app, "PATCH", &format!("/scim/v2/Users/{js}"), t, patch(json!([{"op": "replace", "path": "userName", "value": "jdoe@corp.example"}]))).await;
    assert_eq!((s, v["userName"].clone()), (StatusCode::OK, json!("jdoe@corp.example")), "{v}");
    let (sess, _) = st.auth.start_session("jdoe@corp.example").unwrap();
    assert_eq!(call(&app, "GET", "/api/v1/me/fixlist", &sess, Value::Null).await.1, json!({"nodes": ["DC01"]}));
    let (s, v2, _) = call(&app, "POST", "/scim/v2/Users", t, user("jsmith@corp.example", "oid-10", json!([]))).await;
    assert_eq!(s, StatusCode::CREATED, "{v2}");
    let (sess, _) = st.auth.start_session("jsmith@corp.example").unwrap();
    assert_eq!(call(&app, "GET", "/api/v1/me/fixlist", &sess, Value::Null).await.1, Value::Null);
    for id in [&js, &v2["id"].as_str().unwrap().to_string()] {
        assert_eq!(call(&app, "DELETE", &format!("/scim/v2/Users/{id}"), t, Value::Null).await.0, StatusCode::NO_CONTENT);
    }

    // An account provisioned inactive cannot be claimed by a first sign-in.
    let mut body = user("carol@corp.example", "oid-4", json!([]));
    body["active"] = json!(false);
    let (s, v, _) = call(&app, "POST", "/scim/v2/Users", t, body).await;
    assert_eq!((s, v["active"].clone()), (StatusCode::CREATED, json!(false)));
    assert!(st.auth.upsert_oidc_user("https://idp.example", "sub-carol", "carol@corp.example", Role::Viewer).is_err());
    assert!(st.auth.get("carol@corp.example").unwrap().oidc_subject.is_none(), "not linked while inactive");
    let carol = v["id"].as_str().unwrap().to_string();
    assert_eq!(call(&app, "DELETE", &format!("/scim/v2/Users/{carol}"), t, Value::Null).await.0, StatusCode::NO_CONTENT);

    // Rename: unique, ends sessions.
    let (s, _, _) = call(&app, "PATCH", &format!("/scim/v2/Users/{id}"), t, patch(json!([{"op": "replace", "path": "userName", "value": "bob@corp.example"}]))).await;
    assert_eq!(s, StatusCode::CONFLICT);
    let (s, v, _) = call(&app, "PATCH", &format!("/scim/v2/Users/{id}"), t, patch(json!([{"op": "replace", "path": "userName", "value": "alice.a@corp.example"}]))).await;
    assert_eq!((s, v["userName"].clone()), (StatusCode::OK, json!("alice.a@corp.example")));
    assert!(st.auth.get("alice@corp.example").is_none() && st.auth.get("alice.a@corp.example").is_some());

    // PUT replaces; allow_admin lets roles grant admin.
    let (s, _, _) = call(&app, "PUT", "/api/v1/scim", a, json!({"enabled": true, "default_role": "viewer", "allow_admin": true})).await;
    assert_eq!(s, StatusCode::OK);
    let mut body = user("alice.a@corp.example", "oid-1", json!([{"value": "admin"}]));
    body["active"] = json!(true);
    let (s, v, _) = call(&app, "PUT", &format!("/scim/v2/Users/{id}"), t, body).await;
    assert_eq!((s, v["roles"][0]["value"].clone()), (StatusCode::OK, json!("admin")), "{v}");
    assert!(st.auth.get("alice.a@corp.example").unwrap().environments.is_empty(), "admins are never limited");

    // Paging.
    let (_, v, _) = call(&app, "GET", "/scim/v2/Users?startIndex=2&count=1", t, Value::Null).await;
    assert_eq!((v["totalResults"].clone(), v["itemsPerPage"].clone(), v["startIndex"].clone()), (json!(2), json!(1), json!(2)));

    // Delete.
    let (s, _, _) = call(&app, "DELETE", &format!("/scim/v2/Users/{bob}"), t, Value::Null).await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    assert_eq!(call(&app, "GET", &format!("/scim/v2/Users/{bob}"), t, Value::Null).await.0, StatusCode::NOT_FOUND);
    assert!(st.auth.get("bob@corp.example").is_none());

    // Audit and token rotation.
    let (_, audit, _) = call(&app, "GET", "/api/v1/audit?limit=200", a, Value::Null).await;
    let actions: Vec<&str> = audit["entries"].as_array().unwrap().iter().filter_map(|e| e["action"].as_str()).collect();
    for want in ["scim-user-created", "scim-user-updated", "scim-user-deleted", "scim-token-created"] {
        assert!(actions.contains(&want), "{want}: {actions:?}");
    }
    let (_, v, _) = call(&app, "POST", "/api/v1/scim/token", a, Value::Null).await;
    assert_eq!(call(&app, "GET", "/scim/v2/Users", t, Value::Null).await.0, StatusCode::UNAUTHORIZED, "old token revoked");
    assert_eq!(call(&app, "GET", "/scim/v2/Users", v["token"].as_str().unwrap(), Value::Null).await.0, StatusCode::OK);
    let (_, _, _) = call(&app, "PUT", "/api/v1/scim", a, json!({"enabled": false})).await;
    assert_eq!(call(&app, "GET", "/scim/v2/Users", v["token"].as_str().unwrap(), Value::Null).await.0, StatusCode::UNAUTHORIZED, "disabled");
    let _ = std::fs::remove_dir_all(&data);
}
