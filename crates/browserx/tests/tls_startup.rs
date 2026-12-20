//! `browserx serve` and `browserx config check` refuse unusable TLS material before touching any
//! state or binding a port.
#![cfg(unix)]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Output;

struct Fixture {
    dir: tempfile::TempDir,
    cert: PathBuf,
    key: PathBuf,
}

impl Fixture {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let generated = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let (cert, key) = (dir.path().join("cert.pem"), dir.path().join("key.pem"));
        std::fs::write(&cert, generated.cert.pem()).unwrap();
        std::fs::write(&key, generated.signing_key.serialize_pem()).unwrap();
        std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o600)).unwrap();
        Self { dir, cert, key }
    }

    fn state(&self) -> PathBuf {
        self.dir.path().join("state")
    }

    fn config(&self) -> PathBuf {
        let path = self.dir.path().join("browserx.toml");
        std::fs::write(
            &path,
            format!(
                "[[auth.api_keys]]\nname = \"dev\"\nsha256 = \"{zero}\"\n\n\
                 [server]\nlisten = \"127.0.0.1:0\"\nops_listen = \"127.0.0.1:0\"\n\
                 tls_cert_file = {cert:?}\ntls_key_file = {key:?}\n\n\
                 [storage]\nstate_dir = {state:?}\nsnapshot_key_file = {snap:?}\n\n\
                 [runtime.launch_profiles.default]\nexecutable = \"/nonexistent/chromium\"\n",
                zero = "0".repeat(64),
                cert = self.cert.display().to_string(),
                key = self.key.display().to_string(),
                state = self.state().display().to_string(),
                snap = self.dir.path().join("snapshot.key").display().to_string(),
            ),
        )
        .unwrap();
        path
    }
}

fn run(args: &[&str], config: &Path) -> Output {
    std::process::Command::new(env!("CARGO_BIN_EXE_browserx"))
        .args(args)
        .arg("--config")
        .arg(config)
        .output()
        .unwrap()
}

fn stderr(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

#[test]
fn good_material_passes_the_check() {
    let f = Fixture::new();
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_browserx"))
        .args(["config", "check"])
        .arg(f.config())
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(out.status.success(), "{stdout}{}", stderr(&out));
    assert!(stdout.contains("api tls:           on"), "{stdout}");
    assert!(stdout.contains("https://127.0.0.1:0"), "{stdout}");
}

#[test]
fn unusable_material_stops_serve_before_any_state_is_created() {
    type Break = fn(&Fixture);
    let breaks: [(&str, Break); 5] = [
        ("missing key", |f| std::fs::remove_file(&f.key).unwrap()),
        ("missing certificate", |f| {
            std::fs::remove_file(&f.cert).unwrap()
        }),
        ("garbage certificate", |f| {
            std::fs::write(&f.cert, "nope\n").unwrap()
        }),
        ("garbage key", |f| {
            std::fs::write(
                &f.key,
                "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n",
            )
            .unwrap();
        }),
        ("shared key", |f| {
            std::fs::set_permissions(&f.key, std::fs::Permissions::from_mode(0o644)).unwrap();
        }),
    ];
    for (name, break_it) in breaks {
        let f = Fixture::new();
        break_it(&f);
        let config = f.config();
        let out = run(&["serve"], &config);
        assert!(!out.status.success(), "{name}: serve started");
        let err = stderr(&out);
        assert!(err.contains("TLS"), "{name}: {err}");
        assert!(
            !f.state().exists(),
            "{name}: state was created before the refusal"
        );

        let check = std::process::Command::new(env!("CARGO_BIN_EXE_browserx"))
            .args(["config", "check"])
            .arg(&config)
            .output()
            .unwrap();
        assert!(!check.status.success(), "{name}: config check passed");
    }
}

#[test]
fn half_configured_tls_is_a_configuration_error() {
    let f = Fixture::new();
    let config = f.config();
    let text = std::fs::read_to_string(&config).unwrap();
    let without_key: String = text
        .lines()
        .filter(|l| !l.starts_with("tls_key_file"))
        .map(|l| format!("{l}\n"))
        .collect();
    std::fs::write(&config, without_key).unwrap();
    let out = run(&["serve"], &config);
    assert!(!out.status.success());
    assert!(
        stderr(&out).contains("must be set together"),
        "{}",
        stderr(&out)
    );
}
