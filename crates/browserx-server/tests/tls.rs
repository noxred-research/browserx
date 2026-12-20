//! The optional TLS listener, over loopback with throwaway certificates: HTTPS and WSS work,
//! plaintext is refused, the handshake is bounded and counted against the connection cap, and
//! the request-head limit still applies after the handshake.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::net::SocketAddr;
use std::os::unix::fs::PermissionsExt;
use std::sync::Arc;
use std::time::{Duration, Instant};

use browserx_core::clock::SystemClock;
use browserx_egress::EgressPolicy;
use browserx_pool::Pool;
use browserx_pool::testing::FakeRuntime;
use browserx_server::{AppState, Authenticator, ServerLimits, TlsServer, serve_tls};
use browserx_store::{MemoryLeaseStore, MemorySnapshotStore, Sealer};
use common::{KEY, keys, test_pool_config};
use rustls::pki_types::{CertificateDer, ServerName};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

struct Tls {
    api: SocketAddr,
    ops: SocketAddr,
    cert: CertificateDer<'static>,
    cert_pem: String,
    stop: Option<tokio::sync::oneshot::Sender<()>>,
    server: Option<tokio::task::JoinHandle<browserx_core::Result<()>>>,
    _dir: tempfile::TempDir,
}

impl Tls {
    async fn start(handshake: Duration, tune: impl FnOnce(&mut ServerLimits)) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let generated = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let cert_pem = generated.cert.pem();
        let (cert_path, key_path) = (dir.path().join("cert.pem"), dir.path().join("key.pem"));
        std::fs::write(&cert_path, &cert_pem).unwrap();
        std::fs::write(&key_path, generated.signing_key.serialize_pem()).unwrap();
        std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600)).unwrap();
        let tls = TlsServer::from_pem_files(&cert_path, &key_path, handshake).unwrap();

        let api = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let ops = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (api_addr, ops_addr) = (api.local_addr().unwrap(), ops.local_addr().unwrap());
        let mut cfg = test_pool_config();
        cfg.maintenance_interval = Duration::from_millis(200);
        cfg.owner_quotas = keys(16)
            .into_iter()
            .map(|k| (k.name, k.max_sessions))
            .collect();
        let fake = FakeRuntime::new();
        let pool = Pool::new(
            cfg,
            Arc::new(fake),
            Arc::new(MemoryLeaseStore::new()),
            Arc::new(MemorySnapshotStore::new()),
            Arc::new(Sealer::new(
                "test0001".into(),
                &browserx_store::Zeroizing::new([9u8; 32]),
            )),
            Arc::new(SystemClock),
            EgressPolicy::default(),
            dir.path().join("profiles"),
        )
        .unwrap();
        pool.start().await.unwrap();
        let state = AppState::new(
            pool,
            Authenticator::new(&keys(16)).unwrap(),
            &format!("https://localhost:{}", api_addr.port()),
            "default".into(),
            Arc::new(|| Ok(())),
        )
        .unwrap();
        let mut limits = ServerLimits {
            download_root: dir.path().join("downloads"),
            ..ServerLimits::default()
        };
        tune(&mut limits);
        state.set_limits(limits);
        let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
        let server = tokio::spawn(serve_tls(state, api, ops, Some(tls), async move {
            let _ = stopped.await;
        }));
        Self {
            api: api_addr,
            ops: ops_addr,
            cert: generated.cert.der().clone(),
            cert_pem,
            stop: Some(stop),
            server: Some(server),
            _dir: dir,
        }
    }

    fn client(&self) -> reqwest::Client {
        reqwest::Client::builder()
            .add_root_certificate(reqwest::Certificate::from_pem(self.cert_pem.as_bytes()).unwrap())
            .resolve("localhost", self.api)
            .build()
            .unwrap()
    }

    fn url(&self, path: &str) -> String {
        format!("https://localhost:{}{path}", self.api.port())
    }

    /// A completed TLS handshake with the API listener.
    async fn connect(&self) -> tokio_rustls::client::TlsStream<TcpStream> {
        let mut roots = rustls::RootCertStore::empty();
        roots.add(self.cert.clone()).unwrap();
        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let config = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        let tcp = TcpStream::connect(self.api).await.unwrap();
        tokio_rustls::TlsConnector::from(Arc::new(config))
            .connect(ServerName::try_from("localhost").unwrap(), tcp)
            .await
            .unwrap()
    }

    async fn stop(&mut self) {
        if let Some(stop) = self.stop.take() {
            let _ = stop.send(());
        }
        if let Some(server) = self.server.take() {
            server.await.unwrap().unwrap();
        }
    }
}

impl Drop for Tls {
    fn drop(&mut self) {
        if let Some(stop) = self.stop.take() {
            let _ = stop.send(());
        }
    }
}

/// Reads until the peer closes or `limit` passes; returns what arrived and whether it closed.
async fn read_until_closed<S: AsyncReadExt + Unpin>(s: &mut S, limit: Duration) -> (Vec<u8>, bool) {
    let mut out = Vec::new();
    let deadline = Instant::now() + limit;
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        let mut buf = [0u8; 1024];
        match tokio::time::timeout(left, s.read(&mut buf)).await {
            Err(_) => return (out, false),
            Ok(Ok(0) | Err(_)) => return (out, true),
            Ok(Ok(n)) => out.extend_from_slice(&buf[..n]),
        }
    }
}

#[tokio::test]
async fn https_api_and_wss_relay_work_and_urls_are_wss() {
    let mut tls = Tls::start(Duration::from_secs(5), |_| {}).await;
    let client = tls.client();

    // Unauthenticated: the router answers over TLS.
    let resp = client.get(tls.url("/v1/sessions")).send().await.unwrap();
    assert_eq!(resp.status(), 401);
    let resp = client
        .get(tls.url("/v1/launch-profiles"))
        .bearer_auth(KEY)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);

    let resp = client
        .post(tls.url("/v1/sessions"))
        .bearer_auth(KEY)
        .json(&json!({}))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 201);
    let session: Value = resp.json().await.unwrap();
    let cdp_url = session["cdp_url"].as_str().unwrap();
    assert!(
        cdp_url.starts_with(&format!("wss://localhost:{}/cdp/", tls.api.port())),
        "{cdp_url}"
    );

    // The WebSocket upgrade completes inside the TLS connection.
    let path = cdp_url.split_once(&tls.api.port().to_string()).unwrap().1;
    let mut conn = tls.connect().await;
    let request = format!(
        "GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\
         Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n"
    );
    conn.write_all(request.as_bytes()).await.unwrap();
    let mut head = [0u8; 12];
    tokio::time::timeout(Duration::from_secs(5), conn.read_exact(&mut head))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&head, b"HTTP/1.1 101");
    drop(conn);

    // The operations listener is unchanged: plaintext, and not a TLS endpoint.
    let health = reqwest::get(format!("http://{}/healthz", tls.ops))
        .await
        .unwrap();
    assert_eq!(health.status(), 200);
    tls.stop().await;
}

#[tokio::test]
async fn a_client_that_does_not_trust_the_certificate_gets_no_session() {
    let tls = Tls::start(Duration::from_secs(5), |_| {}).await;
    let untrusting = reqwest::Client::builder()
        .resolve("localhost", tls.api)
        .build()
        .unwrap();
    assert!(
        untrusting
            .get(tls.url("/v1/launch-profiles"))
            .bearer_auth(KEY)
            .send()
            .await
            .is_err()
    );
}

#[tokio::test]
async fn plaintext_is_refused_without_an_http_answer() {
    let mut tls = Tls::start(Duration::from_secs(5), |_| {}).await;
    let mut tcp = TcpStream::connect(tls.api).await.unwrap();
    let request = format!(
        "GET /v1/launch-profiles HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {KEY}\r\n\r\n"
    );
    tcp.write_all(request.as_bytes()).await.unwrap();
    let (answer, closed) = read_until_closed(&mut tcp, Duration::from_secs(5)).await;
    assert!(closed, "the listener keeps a plaintext client open");
    assert!(
        !answer.windows(5).any(|w| w == b"HTTP/"),
        "plaintext got an HTTP answer: {}",
        String::from_utf8_lossy(&answer)
    );
    assert!(
        !String::from_utf8_lossy(&answer).contains("launch"),
        "plaintext request reached the router"
    );

    // The listener is unharmed.
    let resp = tls
        .client()
        .get(tls.url("/v1/launch-profiles"))
        .bearer_auth(KEY)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    tls.stop().await;
}

#[tokio::test]
async fn a_stalled_handshake_is_closed_and_counts_against_the_connection_cap() {
    let mut tls = Tls::start(Duration::from_secs(1), |l| l.max_connections = 1).await;

    // Connected, silent: holds the only permit while it "handshakes".
    let mut stalled = TcpStream::connect(tls.api).await.unwrap();
    tokio::time::sleep(Duration::from_millis(200)).await;
    let mut over_cap = TcpStream::connect(tls.api).await.unwrap();
    let (_, closed) = read_until_closed(&mut over_cap, Duration::from_millis(800)).await;
    assert!(closed, "a connection over the cap is closed at once");

    // The stalled one is cut when the handshake bound passes.
    let started = Instant::now();
    let (_, closed) = read_until_closed(&mut stalled, Duration::from_secs(5)).await;
    assert!(closed, "the handshake is not bounded");
    assert!(started.elapsed() < Duration::from_secs(4));

    // The permit came back.
    let resp = tls
        .client()
        .get(tls.url("/v1/launch-profiles"))
        .bearer_auth(KEY)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    tls.stop().await;
}

#[tokio::test]
async fn the_request_head_timeout_applies_after_the_handshake() {
    let mut tls = Tls::start(Duration::from_secs(5), |l| {
        l.header_read_timeout = Duration::from_secs(1);
    })
    .await;
    let mut conn = tls.connect().await;
    conn.write_all(b"GET /v1/launch-profiles HTTP/1.1\r\nHost: local")
        .await
        .unwrap();
    let started = Instant::now();
    let (_, closed) = read_until_closed(&mut conn, Duration::from_secs(5)).await;
    assert!(closed, "an incomplete request head holds the connection");
    assert!(started.elapsed() < Duration::from_secs(4));
    tls.stop().await;
}
