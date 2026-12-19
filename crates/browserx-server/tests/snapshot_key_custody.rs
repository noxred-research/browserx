//! A worker started without the key that sealed a profile's snapshot refuses the restore with an
//! explicit failure, keeps the snapshot, and launches no browser. With the key listed as retired
//! the same request restores. Synthetic keys and state only.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::path::Path;
use std::sync::Arc;

use browserx_core::clock::SystemClock;
use browserx_egress::EgressPolicy;
use browserx_pool::Pool;
use browserx_pool::testing::FakeRuntime;
use browserx_server::{AppState, Authenticator, serve};
use browserx_store::{FileSnapshotStore, MemoryLeaseStore, Sealer};
use common::{KEY, keys, test_pool_config};
use reqwest::Method;
use serde_json::{Value, json};
use tokio::net::TcpListener;

/// One worker over a shared state directory, as after a restart.
struct Worker {
    api: String,
    client: reqwest::Client,
    fake: FakeRuntime,
    stop: Option<tokio::sync::oneshot::Sender<()>>,
    server: Option<tokio::task::JoinHandle<browserx_core::Result<()>>>,
}

impl Worker {
    async fn start(state: &Path, sealer: Sealer) -> Self {
        let fake = FakeRuntime::new();
        let pool = Pool::new(
            test_pool_config(),
            Arc::new(fake.clone()),
            Arc::new(MemoryLeaseStore::new()),
            Arc::new(FileSnapshotStore::new(state.join("snapshots")).unwrap()),
            Arc::new(sealer),
            Arc::new(SystemClock),
            EgressPolicy::default(),
            state.join("profiles"),
        )
        .unwrap();
        pool.start().await.unwrap();
        let api = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let ops = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", api.local_addr().unwrap());
        let app = AppState::new(
            pool,
            Authenticator::new(&keys(4)).unwrap(),
            &base,
            "default".into(),
            Arc::new(|| Ok(())),
        )
        .unwrap();
        let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
        let server = tokio::spawn(serve(app, api, ops, async move {
            let _ = stopped.await;
        }));
        Self {
            api: base,
            client: reqwest::Client::new(),
            fake,
            stop: Some(stop),
            server: Some(server),
        }
    }

    async fn call(&self, method: Method, path: &str, body: Option<Value>) -> (u16, Value) {
        let mut req = self
            .client
            .request(method, format!("{}{path}", self.api))
            .bearer_auth(KEY);
        if let Some(body) = body {
            req = req.json(&body);
        }
        let resp = req.send().await.unwrap();
        let status = resp.status().as_u16();
        (status, resp.json().await.unwrap_or(Value::Null))
    }

    async fn shut_down(mut self) {
        let _ = self.stop.take().unwrap().send(());
        self.server.take().unwrap().await.unwrap().unwrap();
    }
}

#[tokio::test]
async fn restore_without_the_designated_retired_key_fails_and_launches_no_browser() {
    let dir = tempfile::tempdir().unwrap();
    let state = dir.path().join("state");
    let keys_dir = dir.path().join("keys");
    let (old_key, new_key) = (keys_dir.join("old.key"), keys_dir.join("new.key"));
    std::fs::create_dir_all(&keys_dir).unwrap();
    Sealer::generate_key_file(&old_key).unwrap();
    Sealer::generate_key_file(&new_key).unwrap();
    let old_id = Sealer::from_key_file(&old_key).unwrap().key_id().to_owned();
    let new_id = Sealer::from_key_file(&new_key).unwrap().key_id().to_owned();
    assert_ne!(old_id, new_id);

    // Seal a snapshot of an empty synthetic profile with the key that is later withheld.
    let before = Worker::start(&state, Sealer::from_key_file(&old_key).unwrap()).await;
    let (code, created) = before
        .call(
            Method::POST,
            "/v1/sessions",
            Some(json!({"persistence": "snapshot"})),
        )
        .await;
    assert_eq!(code, 201, "{created}");
    let session = created["session"]["session_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let profile = created["session"]["profile_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let token = created["token"].as_str().unwrap().to_owned();
    let (code, body) = {
        let resp = before
            .client
            .post(format!("{}/v1/sessions/{session}/snapshot", before.api))
            .bearer_auth(KEY)
            .header("X-BrowserX-Token", &token)
            .send()
            .await
            .unwrap();
        (resp.status().as_u16(), resp.text().await.unwrap())
    };
    assert_eq!(code, 200, "{body}");
    let (code, _) = before
        .call(Method::DELETE, &format!("/v1/sessions/{session}"), None)
        .await;
    assert!(code < 300, "release failed with {code}");
    let list = format!("/v1/profiles/{profile}/snapshots");
    let (code, listed) = before.call(Method::GET, &list, None).await;
    assert_eq!(code, 200);
    let retained = listed["snapshots"].as_array().unwrap().len();
    assert!(retained >= 1);
    assert!(listed.to_string().contains(&old_id));
    before.shut_down().await;

    // Restart with only the new key: the old one is neither active nor retired.
    let restore = json!({"persistence": "snapshot", "profile_id": profile});
    let without = Worker::start(&state, Sealer::from_key_file(&new_key).unwrap()).await;
    let (code, body) = without
        .call(Method::POST, "/v1/sessions", Some(restore.clone()))
        .await;
    assert_eq!(code, 500, "{body}");
    assert_eq!(body["error"]["code"], "crypto");
    // The client sees the category only; the key id stays in the worker log.
    assert_eq!(body["error"]["message"], "internal error");
    assert!(!body.to_string().contains(&old_id));
    assert_eq!(
        without.fake.launch_count(),
        0,
        "a refused restore must not launch a browser"
    );
    // Nothing was replaced or deleted: the profile and its snapshots are intact.
    let (code, listed) = without.call(Method::GET, &list, None).await;
    assert_eq!(code, 200);
    assert_eq!(listed["snapshots"].as_array().unwrap().len(), retained);
    // A repeat fails the same way; it does not fall back to a fresh process.
    let (code, _) = without
        .call(Method::POST, "/v1/sessions", Some(restore.clone()))
        .await;
    assert_eq!(code, 500);
    assert_eq!(without.fake.launch_count(), 0);
    without.shut_down().await;

    // Control: the same state restores once the old key is listed as retired.
    let mut sealer = Sealer::from_key_file(&new_key).unwrap();
    sealer.add_retired_key_file(&old_key).unwrap();
    let recovered = Worker::start(&state, sealer).await;
    let (code, body) = recovered
        .call(Method::POST, "/v1/sessions", Some(restore))
        .await;
    assert_eq!(code, 201, "{body}");
    assert_eq!(body["session"]["last_recovery"], "restored_from_snapshot");
    assert_eq!(recovered.fake.launch_count(), 1);
    recovered.shut_down().await;
}
