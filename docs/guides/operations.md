# Operations

Running a BrowserX worker: what to watch, how to back it up, how to rotate keys, how to restart and upgrade without surprises.

## Deployment shape

- One worker is one process on one machine. It owns the browsers it launched. If the worker crashes they keep running until the next worker starts and kills the ones it can verify (see [startup reconciliation](../design/recovery.md#startup-reconciliation)).
- Run it as an unprivileged user with a dedicated `state_dir`, under a supervisor that restarts it (systemd, a container runtime).
- Size the host for `pool.max_browsers` browsers. A headless Chromium typically needs several hundred MiB; leave headroom for page memory and for browsers being launched or torn down.
- For any remote client enable the [built-in TLS listener](configuration.md#tls) or put a TLS-terminating reverse proxy in front; keep paths for `/cdp/` out of any proxy's logs. See [isolation and security](../design/isolation-and-security.md#transport).
- Expose the ops listener only to your orchestrator and monitoring.

## Health and readiness

| Endpoint | Use it for | Healthy when |
| --- | --- | --- |
| `GET /healthz` | Liveness probe: restart the worker if it fails | The process is alive and serving (`200`, body `ok`) |
| `GET /readyz` | Readiness probe: send traffic only when it passes | The lease store is reachable, the default launch profile exists and its executable can be found, and the worker is not draining |

`/readyz` answers `200 {"ready": true}` or `503 {"ready": false, "problems": [...]}`. The reasons are fixed strings (`draining`, `lease store unreachable`, `default launch profile is not available`, `browser executable not found`, `no Chromium found ...`): they never carry backend error text, addresses, paths or configured names, because probe responses often end up in load-balancer and monitoring logs. The detail is in the worker log (`readiness:` warnings). It turns to failure at the start of a graceful shutdown, so a load balancer stops sending new sessions while existing ones drain.

## Metrics

`GET /metrics` on the ops listener returns Prometheus text.

| Metric | Type | Labels | Meaning |
| --- | --- | --- | --- |
| `browserx_sessions` | gauge | `status` | Sessions by lifecycle state (terminal ones until they are purged) |
| `browserx_browsers` | gauge | `isolation` | Running browser processes by isolation mode |
| `browserx_admissions_total` | counter | `result` | Admission decisions: `accepted`, `queue_full`, `timeout`, `quota`, `failed` |
| `browserx_queue_depth` | gauge | | Admissions waiting for capacity |
| `browserx_recoveries_total` | counter | `outcome` | Recoveries by outcome: `restored_from_profile`, `restored_from_snapshot`, `fresh_process`, `lost` |
| `browserx_launch_seconds` | histogram | | Browser launch time |
| `browserx_relay_connections` | gauge | | Open CDP relay connections |
| `browserx_snapshots_total` | counter | `result` | Snapshot attempts: `ok`, `failed`, `stale` (a superseded generation, discarded) |
| `browserx_egress_refused_total` | counter | | Connections refused by the egress policy |

Useful alerts:

| Condition | Why it matters |
| --- | --- |
| `browserx_queue_depth` stays near `pool.queue_capacity` | Clients are about to see `429 capacity`; raise `max_browsers` or add a worker |
| `rate(browserx_recoveries_total[10m])` rises | Browsers are crashing: memory pressure, bad pages, a bad build |
| `increase(browserx_recoveries_total{outcome="lost"}[1h])` above 0 | Recovery failed after its attempts, so sessions were lost |
| `browserx_snapshots_total{result="failed"}` increases | Snapshots are failing: key file, disk space, a stuck browser |
| `browserx_launch_seconds` p95 climbs | Host saturation or a slow executable |
| `/readyz` fails while `/healthz` passes | The worker is alive but cannot serve: store, launch profile or draining |

### Worker alerts

Start with the [Prometheus example](../../deploy/monitoring/prometheus.example.yml) and
[worker rules](../../deploy/monitoring/prometheus-rules.yml). Keep the `browserx` job name, set one
target per worker and use unique `instance` labels. The example assumes Prometheus runs on the
worker host. Do not expose the ops listener publicly. From the repository root, check before reloading:

```sh
cd deploy/monitoring
promtool check config prometheus.example.yml
promtool check rules prometheus-rules.yml
promtool test rules prometheus-rules.test.yml
```

Import the [Grafana dashboard](../../deploy/monitoring/grafana/browserx-workers.json), select
the Prometheus data source and filter by worker. Its path is `/d/browserx-workers` relative to Grafana.
Route `severity=page` to on-call and `severity=ticket` to the work queue. Send `severity=watchdog`
to a separate heartbeat receiver; configure it to notify on **absence**, not on receipt.
The sample does not configure notification destinations.

| Alert | First response | Recovery check |
| --- | --- | --- |
| `BrowserXWorkerDown` | After two minutes of failed scrapes, check the worker supervisor, ops address and scrape path. Check `/healthz` locally before restarting. | `up` returns to 1 and `/readyz` passes. |
| `BrowserXTargetsMissing` | No targets remain for five minutes. Check service discovery, job name and the last Prometheus reload. Compare the target list with worker inventory. | Every expected worker appears, not just one. |
| `BrowserXMetricsMissing` | A successful scrape lacks the queue gauge for five minutes. Check the port and metric relabeling. | Each target exposes `browserx_queue_depth` even at zero. |
| `BrowserXAdmissionPressure` | Ten minutes of waiting with recent timeouts or full queues. Inspect capacity, lease expiry and memory before increasing browser limits. Quota refusals do not trigger this alert. | The queue drains and timeouts and overflows stop. |
| `BrowserXSnapshotsFailing` | Failed writes persist across five-minute windows for 15 minutes. Check disk space, permissions and key availability. Preserve old keys and backups. | A new snapshot succeeds and a controlled restore passes. |
| `BrowserXRecoveryLost` | A loss occurred in the last hour. Correlate crashes, restart times and memory pressure. Check configured recovery policy before treating a loss as unexpected. | Confirm recovery on a disposable session; historical losses stay visible for one hour. |
| `BrowserXLaunchSlow` | Estimated launch p95 exceeds five seconds for ten minutes. Check CPU, memory and the executable version. Inspect sample volume before changing limits. | Launches return below threshold under representative load. |
| `BrowserXWatchdog` | On missed heartbeats, check rule evaluation, Alertmanager routing and the receiver independently of worker health. | Confirm a fresh heartbeat reaches the receiver. |

A successful scrape does not prove readiness. Probe `/healthz` and `/readyz` separately and monitor
host disk and memory. A worker removed from discovery while others remain needs an inventory check.
For a staging drill, silence production routes, remove one test target, then stop its scrape endpoint
after restoring discovery. Verify missing-target and down notifications separately, restore the endpoint,
and confirm resolution. Record notification and recovery times. Never use production sessions for the drill.

## Logs

Structured logs go to standard error through `tracing`. Choose the format with `--log-format json|text` on `browserx serve` and the filter with `RUST_LOG` (default `info`). Examples: `RUST_LOG=info,browserx_pool=debug`, `RUST_LOG=browserx_egress=debug`.

Lease tokens, API keys, proxy credentials and the CDP relay path are never logged. If you see one in your own aggregation, it came from something in front of the worker (a reverse proxy access log).

## Backups

Everything persistent lives under `state_dir` and the key file named by `storage.snapshot_key_file`, which must sit outside `state_dir` (browsers run as the worker's uid, so the key must not be readable through one).

| Path | What it is | How to back it up |
| --- | --- | --- |
| `browserx.db` (+ `-wal`, `-shm`) | SQLite lease registry in WAL mode | Use the SQLite online backup (`sqlite3 browserx.db ".backup 'copy.db'"`), or stop the worker and copy all three files together. Copying only `browserx.db` while the worker runs can produce an inconsistent copy |
| `snapshots/<profile_id>/` | Sealed snapshots. Files are written atomically and never modified | Copy at any time; for a consistent set copy the whole directory with a tool that tolerates files appearing |
| `profiles/<profile_id>/`, `profiles/.owners/` | Live Chromium profile directories, and the ownership records of every persistent identity (snapshot profiles included) | Copy only a profile whose session is `closed` (no browser holds `.browserx.lock`). A copy of a running profile is not reliable |
| `tmp/` | Temporary directories of running ephemeral browsers | Do not back up |
| the snapshot key files (active and retired) | The keys that seal and open snapshots | Back it up **separately** from the snapshots, with strict access. Without it the snapshots cannot be read; with it next to them, they are not encrypted in any useful sense |

Restoring a backup to a fresh `state_dir`:

1. Put the key file, `snapshots/`, `browserx.db`, `profiles/.owners/` and the profile directories in place with owner-only permissions (`0700` for directories, `0600` for files).
2. Start the worker. It first kills browsers left behind by a crashed predecessor and removes their temporary directories, then every lease in a non-terminal state is treated as orphaned and recovered per its recovery policy: `restored_from_snapshot`, `restored_from_profile` or `fresh_process`, or `lost` with `recovery = "none"`. See [startup reconciliation](../design/recovery.md#startup-reconciliation).
3. Profile sessions restored onto another machine come back as `restored_from_profile` only if the profile directories came with them and are usable with the local Chromium; otherwise treat them as snapshot-less.

A backup of the state directory contains session cookies (in sealed snapshots, and in plain form inside profile directories). Protect backups like the credentials they hold.

## Key rotation

### API keys

API keys live in the configuration as SHA-256 digests. To rotate one without downtime for the new key:

1. `browserx keys new <name>-2` and add the printed `[[auth.api_keys]]` block next to the old one.
2. Restart the worker (below). Clients start using the new key.
3. Remove the old block and restart again once nothing uses it.

The owner of a session is the key's `name`. A key with a **new name** cannot see sessions of the old name, so for a rotation that must keep access to running sessions, create the new key under the same `name` and replace the old digest in one edit and restart. Keys are read at startup; there is no hot reload.

### Lease tokens

A token is per session. Rotate one by [handoff](../design/handoff.md), which replaces it and cuts off the old holder. Do this when a token may have leaked.

### TLS certificate

Only with the built-in TLS listener. The worker reads `server.tls_cert_file` and `server.tls_key_file` once at start, so a renewed certificate takes effect at the next [restart](#restarts-and-upgrades), which ends the sessions' browsers and recovers them as described there. Rotate like this:

1. Write the new chain and key next to the old ones (not over them): the key mode `0600`, owned by the worker's user, outside `storage.state_dir`.
2. Point `tls_cert_file` and `tls_key_file` at the new files and run `browserx config check <file>`. It loads the material and fails on a bad chain, a bad key or a mismatch, without touching the running worker.
3. Restart the worker. If it refuses to start, the old files are still in place: repoint the configuration at them.
4. Delete the old key. If it may have leaked, also revoke the old certificate with your CA.

Renew with a lead time larger than your restart window; a worker keeps serving an expired certificate and clients will refuse it. If `public_base_url` changes with the certificate, clients must use the new `cdp_url` values, which are returned at create and attach.

### Snapshot key

One key is **active** and seals every new snapshot. Earlier keys can be kept as **retired**: they can only open old snapshots, never seal new ones. Each snapshot records the `key_id` of the key that sealed it, and the worker picks the matching key when it reads one.

Rotation without losing restorable state:

1. Generate the new key: `browserx snapshot-key new <new path>`.
2. In the configuration, point `storage.snapshot_key_file` at the new file and list the old file under `storage.retired_snapshot_key_files`:

   ```toml
   [storage]
   snapshot_key_file = "/var/lib/browserx/keys/snapshot-2.key"
   retired_snapshot_key_files = ["/var/lib/browserx/keys/snapshot-1.key"]
   ```

3. Restart the worker (see below). Sessions restore from old snapshots through the retired key; every snapshot taken from now on is sealed with the new key.
4. Old versions disappear as `session.snapshot_keep` prunes them. `GET /v1/profiles/{id}/snapshots` shows the `key_id` of each retained snapshot. Once no snapshot you need still carries the old `key_id`, remove the retired entry and restart.

A snapshot sealed with a key that is neither active nor retired cannot be opened; the restore fails with a `crypto` error (`unknown key_id <id>` in the worker log, a generic `500` for the client). A retired key needs a `key_id` distinct from the active one.

When a key may have leaked, rotation is not enough: every snapshot sealed with it holds session cookies that are credentials. Follow [suspected exposure](#suspected-exposure).

## Suspected exposure

Use this section when a snapshot key file, a sealed snapshot, a backup of `state_dir` or a profile directory may have been readable by someone who should not have had it. It is a custody incident. A key you cannot find is a different problem, covered under [a missing recovery key](#a-missing-recovery-key).

What rotation does and does not do. Rotating the snapshot key changes which key seals **new** snapshots. It does not change a copy that already exists. Anyone who holds a copy of a snapshot and the key that sealed it can read its cookies, whatever the worker is configured with today. Profile directories and their backups hold the same cookies in plain form, with no key at all. Only the site that issued a cookie can make a copy of it useless.

1. **Stop distribution.** Pause backup copy and replication jobs for the affected state. Revoke or narrow access to the places the copies sit: backup storage, replicas and the object store behind `[object_store]` (including old object versions). Do not delete anything yet.
2. **Scope it.** Write down which key ids, which profiles and which copies are involved. `browserx doctor --config browserx.toml` prints the active key id, and `GET /v1/profiles/{id}/snapshots` shows the `key_id` of every retained snapshot. Do not print or paste key file contents. Record the disposition and counts (for example "3 profiles, 2 backups, 1 key id"), never cookie values, key material or snapshot bytes.
3. **Isolate the copies.** Move affected backups and files to a restricted location with owner-only permissions, off the worker's host if it was the exposed one. Do not restore them into a running worker, open them on a shared machine or hand them to review tooling.
4. **Revoke at the sites.** Invalidate the sessions behind the cookies at every site involved: sign out everywhere, reset the credentials or tokens the sessions used. This is the step that revokes anything. It is needed whether the key, the snapshots or both were exposed, because the exposed set may hold a copy you cannot enumerate.
5. **Rotate what the worker uses.** Follow [snapshot key](#snapshot-key) to move new snapshots to a fresh key. If an API key or a lease token may also have been exposed, rotate it as described above.
6. **Remove the affected state.** End the sessions that use an affected profile (`DELETE /v1/profiles/{id}` answers `409` while one does), then delete the profile. Delete affected backups and object versions as well, according to your retention rules. Remove a retired key from `storage.retired_snapshot_key_files` only after every snapshot sealed with it is gone or no longer needed. Dropping it earlier makes those snapshots unrestorable.
7. **Resume.** Return to normal operation only when the data owner confirms that the copies are isolated, that access at the sites has been revoked, and that the [recovery drill](#recovery-drill) below passes on a clean scratch directory.

### Retention and restore

- Keep the active key and every retired key you may still need to open a retained snapshot, in custody separate from the snapshots, with owner-only permissions and outside `state_dir`. A backup that restores files is not proof that the snapshots can be opened: it must come with the key that sealed them.
- `session.snapshot_keep` bounds how many versions of a profile stay on disk. Pruning can remove the last live snapshot sealed with a retired key, but not the copies in your backups. Check the `key_id` values from `GET /v1/profiles/{id}/snapshots` before you drop a retired key from the configuration, and keep the old key in custody while any backup sealed with it still has to restore.
- Give backups an expiry that matches your retention rules and apply it to every copy: when you delete a profile, delete it from backups, replicas and object versions too. A deleted profile that survives in last month's backup is still exposed.
- To restore, follow [restoring a backup](#backups): put the files in place with owner-only permissions, configure the active key and list each key that sealed a retained snapshot under `storage.retired_snapshot_key_files`, start the worker and check `/readyz` and `browserx_recoveries_total`. A restore that is not exercised cannot be relied on.

### Recovery drill

Run the drill after a key change, after a restore procedure change, and on a schedule. Use a scratch `state_dir`, synthetic data only and no real sites or credentials. The drill proves three things: a new snapshot uses the active key, an older snapshot opens only with the key that sealed it, and without that key the restore fails explicitly and starts no browser.

1. Generate two key files with `browserx snapshot-key new`. Configure a scratch worker with the first as active and start it.
2. Create a `persistence = "snapshot"` session without visiting any site, call `POST /v1/sessions/{id}/snapshot`, then release the session. Note the `profile_id`.
3. Check that `GET /v1/profiles/{id}/snapshots` shows the key id the active key file carries (`browserx doctor --config` prints it).
4. Stop the worker. Make the second key the active one and leave the first out of the configuration.
5. Start the worker and create a session with the same `profile_id`. It must fail with `500 internal error`, with `unknown key_id <first key id>` in the worker log. No browser may start (`browserx_browsers` stays at 0), and the profile and its snapshots must still be there.
6. List the first key under `storage.retired_snapshot_key_files` and restart. The same request must now succeed with `last_recovery` set to `restored_from_snapshot`, and new snapshots use the second key.
7. Delete the scratch profile, state directory and key files.

The test `restore_without_the_designated_retired_key_fails_and_launches_no_browser` in `crates/browserx-server/tests/snapshot_key_custody.rs` runs steps 2 to 6 against synthetic state without a browser.

### A missing recovery key

If a snapshot cannot be opened because its key is neither active nor retired, treat it as an availability incident. A new session on that profile fails as in the drill. A running session that needs recovery fails its recovery attempts and ends as `lost` (`browserx_recoveries_total{outcome="lost"}` rises, `BrowserXRecoveryLost` fires).

1. Read the worker log for `unknown key_id <id>` and find that key in your custody records.
2. Restore the key file from its separate backup, with `0600` permissions and outside `state_dir`, list it under `storage.retired_snapshot_key_files` and restart.
3. If no copy of the key exists, the snapshot cannot be recovered. The data owner decides whether to delete the profile (`DELETE /v1/profiles/{id}`) and start a new one.

Do not work around the failure: do not edit snapshot files or their `key_id`, do not copy the snapshots to another worker without the key, and do not generate a key file with a guessed id. A missing key is not permission to bypass verification. If the key's absence is unexplained (it may have been taken, not lost), treat it as an exposure as well and follow the steps above.

## Restarts and upgrades

A worker restart restarts every browser it supervised. Plan it:

1. Stop admission and drain: send `SIGTERM` (or `SIGINT`). The worker stops accepting sessions (`/readyz` fails), closes relays, gives open requests up to 15 seconds to finish, writes final snapshots for snapshot sessions and confirms each browser is gone before it exits.
2. Start the new binary against the same `state_dir` and key file.
3. On start, leases from the previous run are reconciled: each one is recovered (and reported to its controller on the next attach as `restored_from_*` or `fresh_process`) or marked `lost`.

Clients see a restart as a recovery with an outcome other than `resumed_same_process`. That is by design: the browser really was replaced. A controller that reconnects and branches on the outcome handles it correctly.

Pre-1.0, the lease database schema carries a migration table and the snapshot plaintext carries a format version; a worker refuses snapshots whose format is newer than it understands. Read the [changelog](../../CHANGELOG.md) before upgrading, and take a [backup](#backups) first.

## Capacity planning

| Setting | Effect | Guidance |
| --- | --- | --- |
| `pool.max_browsers` | Hard cap on processes | The main memory knob. Start low, watch memory and `browserx_launch_seconds` |
| `pool.max_contexts_per_browser` | Sessions per shared browser | Higher is cheaper and less isolated from a crash |
| `pool.warm_shared_browsers` | Idle shared browsers kept ready | Raises idle memory, cuts shared-session start time |
| `pool.queue_capacity`, `queue_timeout_secs` | How long overload is absorbed | Short queues fail fast; long queues hide overload |
| `auth.api_keys.max_sessions` | One owner's footprint | Set per client, so a runaway client cannot take the pool |
| `session.snapshot_interval_secs` | Snapshot IO and the recovery point | 60 s default; lower it for important state, or snapshot on demand after changes |

### Local sizing sample

On a disposable host with Chromium installed, run:

```sh
cargo test --locked -p browserx-server --test e2e_chromium -- --nocapture --test-threads=1
```

Require passing tests, both `browserx_sample` lines and no `SKIP:`. The shared-browser
test holds two live sessions together and reports sequential creation times. The
snapshot test reports creation time, sealed payload bytes for one synthetic cookie,
and time from terminating the disposable browser to a successful recovery response.
It checks the restored state separately. Times are in microseconds and include
loopback API overhead, unlike `browserx_launch_seconds`.

These are debug-build samples with in-memory stores, not capacity limits. Measure
your workload with production storage and resource limits before setting quotas.
Two concurrent sessions establish a lower bound only, not a recommended pool size.

## Disk

- Snapshot files are small (cookies and storage of a few origins), but `snapshot_keep` versions of every profile accumulate. Delete profiles you no longer need with `DELETE /v1/profiles/{id}`.
- Profile directories are real Chromium profiles and grow with cache and storage; they are not pruned for you.
- Closed and lost leases are purged after `terminal_retention_secs`.

## Running the real-browser tests in CI

Pull request and push jobs discover Chromium via `BROWSERX_CHROMIUM_PATH`, then `PATH`. Tests can skip when neither provides a browser. The nightly `unit` job instead verifies a pinned Linux x86-64 Chrome for Testing archive before unpacking it in a temporary directory. The runner needs `curl`, `sha256sum`, `unzip` and Chrome's runtime libraries. Download or checksum failures, a missing executable and browser skips fail the nightly gate. The job removes the temporary directory on exit.

For another build, dispatch the workflow with `run_browser_tests` enabled and `chromium_path` set to the absolute executable path on the runner. The manual `browser` job uses the same no-skip check.

## Troubleshooting

| Symptom | Likely cause | What to do |
| --- | --- | --- |
| `browserx doctor` cannot find Chromium | Not installed or not on `PATH` | Install it or set `BROWSERX_CHROMIUM_PATH` |
| Browser exits at once in a container | Sandbox cannot start | Run with `--security-opt seccomp=docker/seccomp-chromium.json` (user namespaces); `--no-sandbox` only knowingly, see [SECURITY.md](../../SECURITY.md#deployment-requirements) |
| `429 capacity` | Queue full, quota reached or `max_browsers` exhausted | Check `browserx_queue_depth`, raise limits or add workers |
| `409 profile_locked` | A running browser holds the profile | Release the other session, or choose another `profile_id` |
| `409 stale_generation` | The lease moved on (recovery or handoff) | Read the session, then re-attach |
| `502 browser` on create | Launch failed or timed out | Check logs, `runtime.startup_timeout_secs`, the executable path and flags |
| `500` on create or attach of a snapshot session; the log says `unknown key_id` | No loaded key matches the snapshot's `key_id` | Add the old key file to `retired_snapshot_key_files`; see [key rotation](#snapshot-key) |
| Sessions `lost` after a restart | Their recovery was `none`, or recovery failed three times | Check the lease's `reason` field and the logs |
| Clients behind TLS get `ws://` URLs | `server.public_base_url` is not the external address | Set it to the `https://` URL clients use |
| Worker refuses to start with `TLS ...` in the message | The certificate or key file is missing, malformed, mismatched, or the key is not `0600` and owned by the worker's user | Fix the file named in the message; `browserx config check` repeats the test |
| Clients get a TLS error or a closed connection from the public port | The client speaks plaintext to a TLS listener, or does not trust the certificate | Use `https://`/`wss://` and a certificate the client trusts for the `public_base_url` host |
