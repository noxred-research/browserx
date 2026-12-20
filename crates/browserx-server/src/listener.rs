//! An HTTP/1 listener, plaintext or TLS, with a request-head read timeout and a connection cap.
//!
//! `axum::serve` has neither, so a client that opens connections and sends
//! nothing (or one byte a second) would hold them forever. Here a connection
//! that does not deliver a complete request head within `header_read_timeout`
//! is closed, and once `max_connections` are open further connections are
//! closed immediately. WebSocket upgrades keep working: the timeout only
//! covers the request head, and an upgraded connection counts until it closes.
//!
//! With TLS the handshake runs inside the connection's own task, after its permit is taken, so
//! connections still handshaking count against the cap. A handshake that fails or exceeds its
//! bound closes the connection; a plaintext client gets no HTTP response. The request-head
//! timeout starts once the handshake is done.

use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use hyper::server::conn::http1;
use hyper_util::rt::{TokioIo, TokioTimer};
use hyper_util::service::TowerToHyperService;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpListener;
use tokio::sync::Semaphore;
use tokio::task::JoinSet;
use tokio_util::sync::CancellationToken;

use crate::tls::TlsServer;

/// Serves `app` on `listener` until `stop` is cancelled, then finishes the
/// requests in flight. Dropping the returned future aborts every connection.
pub(crate) async fn serve_http(
    listener: TcpListener,
    app: Router,
    header_read_timeout: Duration,
    max_connections: usize,
    tls: Option<TlsServer>,
    stop: CancellationToken,
) -> std::io::Result<()> {
    let permits = Arc::new(Semaphore::new(max_connections));
    let mut connections = JoinSet::new();
    loop {
        let (stream, peer) = tokio::select! {
            () = stop.cancelled() => break,
            accepted = listener.accept() => match accepted {
                Ok(accepted) => accepted,
                Err(e) => {
                    // Typically file-descriptor exhaustion: back off instead of spinning.
                    tracing::warn!(error = %e, "accept failed");
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    continue;
                }
            },
        };
        while connections.try_join_next().is_some() {}
        let Ok(permit) = Arc::clone(&permits).try_acquire_owned() else {
            tracing::debug!(%peer, "connection limit reached; closing the new connection");
            continue;
        };
        if let Err(e) = stream.set_nodelay(true) {
            tracing::debug!(%peer, error = %e, "could not set TCP_NODELAY");
        }
        let service = TowerToHyperService::new(app.clone());
        let stop = stop.clone();
        let tls = tls.clone();
        connections.spawn(async move {
            let _permit = permit;
            let Some(tls) = tls else {
                drive(stream, service, header_read_timeout, stop, peer).await;
                return;
            };
            let handshake =
                tokio::time::timeout(tls.handshake_timeout(), tls.acceptor().accept(stream));
            let accepted = tokio::select! {
                () = stop.cancelled() => return,
                accepted = handshake => accepted,
            };
            match accepted {
                Ok(Ok(stream)) => drive(stream, service, header_read_timeout, stop, peer).await,
                Ok(Err(e)) => tracing::debug!(%peer, error = %e, "TLS handshake failed"),
                Err(_) => tracing::debug!(%peer, "TLS handshake timed out"),
            }
        });
    }
    while connections.join_next().await.is_some() {}
    Ok(())
}

/// Runs one HTTP/1 connection to its end, finishing the request in flight on shutdown.
async fn drive<S>(
    stream: S,
    service: TowerToHyperService<Router>,
    header_read_timeout: Duration,
    stop: CancellationToken,
    peer: std::net::SocketAddr,
) where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let connection = http1::Builder::new()
        .timer(TokioTimer::new())
        .header_read_timeout(header_read_timeout)
        .serve_connection(TokioIo::new(stream), service)
        .with_upgrades();
    tokio::pin!(connection);
    let outcome = tokio::select! {
        r = connection.as_mut() => r,
        () = stop.cancelled() => {
            connection.as_mut().graceful_shutdown();
            connection.await
        }
    };
    if let Err(e) = outcome {
        tracing::debug!(%peer, error = %e, "connection ended with an error");
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

    use std::os::unix::fs::PermissionsExt;

    use axum::routing::get;

    use super::*;

    /// A health route answers over HTTPS; the TLS listener never answers plaintext HTTP.
    #[tokio::test]
    async fn health_is_served_over_https() {
        let dir = tempfile::tempdir().unwrap();
        let generated = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let (cert, key) = (dir.path().join("c.pem"), dir.path().join("k.pem"));
        std::fs::write(&cert, generated.cert.pem()).unwrap();
        std::fs::write(&key, generated.signing_key.serialize_pem()).unwrap();
        std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o600)).unwrap();
        let tls = TlsServer::from_pem_files(&cert, &key, Duration::from_secs(5)).unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let stop = CancellationToken::new();
        let app = Router::new().route("/healthz", get(|| async { "ok" }));
        let task = tokio::spawn(serve_http(
            listener,
            app,
            Duration::from_secs(5),
            4,
            Some(tls),
            stop.clone(),
        ));

        let client = reqwest::Client::builder()
            .add_root_certificate(
                reqwest::Certificate::from_pem(generated.cert.pem().as_bytes()).unwrap(),
            )
            .resolve("localhost", addr)
            .build()
            .unwrap();
        let resp = client
            .get(format!("https://localhost:{}/healthz", addr.port()))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 200);
        assert_eq!(resp.text().await.unwrap(), "ok");
        assert!(
            reqwest::get(format!("http://{addr}/healthz"))
                .await
                .is_err(),
            "plaintext HTTP must not be answered by the TLS listener"
        );

        stop.cancel();
        task.await.unwrap().unwrap();
    }
}
