//! `/readyz` reports an unreachable lease registry; `/healthz` keeps answering. Failure reasons
//! are fixed strings that never echo backend errors, configured names or probe internals.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use async_trait::async_trait;
use browserx_core::clock::SystemClock;
use browserx_core::{
    Error, Generation, LeaseStore, Result, SessionId, SessionLease, SessionStatus,
};
use browserx_egress::EgressPolicy;
use browserx_pool::testing::FakeRuntime;
use browserx_server::{AppState, Authenticator, ReadyProbe, serve};
use browserx_store::{MemoryLeaseStore, MemorySnapshotStore, Sealer, Zeroizing};
use serde_json::Value;
use tokio::net::TcpListener;

/// Stands in for a credential in an error text; the response must never carry it.
const CANARY: &str = "canary-not-a-credential";

/// A registry that stops answering when `down` is set.
struct Flaky {
    inner: MemoryLeaseStore,
    down: Arc<AtomicBool>,
}

impl Flaky {
    fn check(&self) -> Result<()> {
        if self.down.load(Ordering::SeqCst) {
            Err(Error::Storage(format!(
                "connect to db.internal as svc password {CANARY} failed"
            )))
        } else {
            Ok(())
        }
    }
}

#[async_trait]
impl LeaseStore for Flaky {
    async fn insert(&self, lease: &SessionLease) -> Result<()> {
        self.check()?;
        self.inner.insert(lease).await
    }
    async fn get(&self, id: SessionId) -> Result<Option<SessionLease>> {
        self.check()?;
        self.inner.get(id).await
    }
    async fn compare_and_swap(&self, expected: Generation, lease: &SessionLease) -> Result<()> {
        self.check()?;
        self.inner.compare_and_swap(expected, lease).await
    }
    async fn list(
        &self,
        owner: Option<&str>,
        statuses: Option<&[SessionStatus]>,
    ) -> Result<Vec<SessionLease>> {
        self.check()?;
        self.inner.list(owner, statuses).await
    }
    async fn purge_terminal(&self, older_than: time::OffsetDateTime) -> Result<u64> {
        self.check()?;
        self.inner.purge_terminal(older_than).await
    }
}

struct Ops {
    url: String,
    stop: tokio::sync::oneshot::Sender<()>,
    server: tokio::task::JoinHandle<Result<()>>,
    _dir: tempfile::TempDir,
}

impl Ops {
    async fn get(&self, path: &str) -> reqwest::Response {
        reqwest::get(format!("{}{path}", self.url)).await.unwrap()
    }

    async fn shut_down(self) {
        let _ = self.stop.send(());
        self.server.await.unwrap().unwrap();
    }
}

async fn start_ops(down: Arc<AtomicBool>, default_profile: &str, probe: ReadyProbe) -> Ops {
    let dir = tempfile::tempdir().unwrap();
    let pool = browserx_pool::Pool::new(
        common::test_pool_config(),
        Arc::new(FakeRuntime::new()),
        Arc::new(Flaky {
            inner: MemoryLeaseStore::new(),
            down,
        }),
        Arc::new(MemorySnapshotStore::new()),
        Arc::new(Sealer::new("test0001".into(), &Zeroizing::new([9u8; 32]))),
        Arc::new(SystemClock),
        EgressPolicy::default(),
        dir.path().join("profiles"),
    )
    .unwrap();
    pool.start().await.unwrap();
    let api = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ops = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", ops.local_addr().unwrap());
    let state = AppState::new(
        pool,
        Authenticator::new(&common::keys(4)).unwrap(),
        &format!("http://{}", api.local_addr().unwrap()),
        default_profile.into(),
        probe,
    )
    .unwrap();
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    let server = tokio::spawn(serve(state, api, ops, async move {
        let _ = stopped.await;
    }));
    Ops {
        url,
        stop,
        server,
        _dir: dir,
    }
}

#[tokio::test]
async fn readyz_reports_an_unreachable_lease_registry() {
    let down = Arc::new(AtomicBool::new(false));
    let ops = start_ops(down.clone(), "default", Arc::new(|| Ok(()))).await;

    assert_eq!(ops.get("/readyz").await.status(), 200);

    down.store(true, Ordering::SeqCst);
    let resp = ops.get("/readyz").await;
    assert_eq!(resp.status(), 503);
    let text = resp.text().await.unwrap();
    assert!(!text.contains(CANARY), "{text}");
    let body: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(body["ready"], false);
    assert_eq!(
        body["problems"],
        serde_json::json!(["lease store unreachable"])
    );
    // Liveness does not depend on the registry.
    assert_eq!(ops.get("/healthz").await.status(), 200);

    down.store(false, Ordering::SeqCst);
    assert_eq!(ops.get("/readyz").await.status(), 200);

    ops.shut_down().await;
}

#[tokio::test]
async fn readyz_reasons_never_echo_names_or_probe_internals() {
    let missing = format!("profile-{CANARY}");
    let ops = start_ops(
        Arc::new(AtomicBool::new(false)),
        &missing,
        Arc::new(|| Err("browser executable not found")),
    )
    .await;

    let resp = ops.get("/readyz").await;
    assert_eq!(resp.status(), 503);
    let text = resp.text().await.unwrap();
    assert!(!text.contains(CANARY), "{text}");
    let body: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(body["ready"], false);
    assert_eq!(
        body["problems"],
        serde_json::json!([
            "default launch profile is not available",
            "browser executable not found"
        ])
    );
    assert_eq!(ops.get("/healthz").await.status(), 200);

    ops.shut_down().await;
}
