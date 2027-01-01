# Open gaps

Gaps that are still open in the code, checked at commit 2b025fb on 2026-12-25. A closed gap is removed
from this file, not struck through. "Core revision 2" closed most of the first list; the numbers that
other documents quote and that are missing here are closed (1 to 27 and 32 to 34).
What each capability does today is in [parity-compat.md](parity-compat.md).

A gap without an issue is in the second table. The owner decides whether it gets one. Do not invent a
number.

## Open, with an issue

| Gap | What is open | Where in the code | Issue |
|---|---|---|---|
| 28 | An object that was committed without a `blobs` row (a crash between commit and publish, a lost S3 answer) is never found: no job compares the store with the database | `crates/rustryx-server/src/wiring/gc.rs` works from rows only | #77 |
| 29 | Neither the local nor the S3 store implements the resumable upload port, so a chunked OCI push answers 501 | `crates/rustryx-core/src/ports/blob.rs` (`ResumableBlobStore`), `crates/rustryx-format-oci/src/uploads.rs` | #66 |
| - | No task kind has a handler and cron definitions never fire: every run is recorded as skipped. `rustryx-tasks` is an empty crate | `crates/rustryx-server/src/wiring/scheduler.rs` | #64 |
| - | Expired audit partitions are not dropped: the function exists and no task calls it | `crates/rustryx-server/src/wiring/maintenance.rs` | #64 |
| - | Cleanup policies are stored but nothing executes them; the preview reports zero candidates | `crates/rustryx-server/src/wiring/ops.rs` | #65 |
| - | Garbage collection has no schedule and refuses to delete untagged manifests | `crates/rustryx-server/src/wiring/gc/start.rs` | #31 |
| - | A browser session after OIDC login ends in five minutes: the refresh token is discarded and there is no refresh grant | `crates/rustryx-server/src/wiring/sso.rs` | #86 |
| - | `ContentPolicy` is wired as a no-op | `crates/rustryx-server/src/wiring/formats.rs` | #85 |
| - | Content events go to a no-op, and nothing reads the outbox | `crates/rustryx-server/src/wiring/formats.rs`, `crates/rustryx-db/src/outbox.rs` | #84 |
| - | `can_see_repository` takes a name and a format only, so it knows neither the anonymous flag of the repository nor a role in its project | `crates/rustryx-core/src/ports/auth.rs` | #96 |
| - | There is no `SECURITY.md` | repository root | #81 |
| - | The blob store port refuses the separate alert-only threshold | `crates/rustryx-db/src/repos/blob_store.rs` | BLOB-12 |
| - | Two series that the dashboard queries are not exported: `redis_requests_total` and `tokio_blocking_queue_depth`. The stale job alert expects the tasks `cleanup` and `audit_rotation`, which no code reports | `crates/rustryx-observability/src/names.rs`, `deploy/monitoring/rustryx-alerts.yaml`, [slo.md](slo.md) | #78 |

## Open, no issue

| Gap | What is open | Where in the code |
|---|---|---|
| 31 | Texts of `Invalid`, `Conflict` and `AlreadyExists` reach clients. The envelope cleans and caps them, but no test reads every service message | `crates/rustryx-api/src/error/tests.rs` |
| 30 | A proxy repository cannot name its own CA bundle | `crates/rustryx-core/src/model.rs` (`ProxyConfig`) |
| - | Upstream credentials of a proxy cannot be set: the create request of neither API has a field for them, although the store seals them and the engine sends them | `crates/rustryx-server/src/wiring/repositories.rs`, `crates/rustryx-server/src/wiring/compat.rs` |
| - | Nothing in the server sweeps stale staging files or abandoned uploads | `crates/rustryx-blob/src/local.rs` (`list_stale_staging` has no caller) |
| - | There is no Redis lock backend; `lock.backend: redis` stops the start | `crates/rustryx-server/src/wiring.rs` |
| - | `database.connect_timeout_secs` is read and not applied; `acquire_timeout_secs` bounds the wait | `crates/rustryx-server/src/wiring/database.rs` |
| - | ETag and Last-Modified of an upstream live in a cache of one node, so another node asks without a condition | `crates/rustryx-format-core/src/context.rs` (`validator_cache_capacity`) |
| - | Downloads are never redirected to a presigned URL, although the S3 store can sign one | `crates/rustryx-blob/src/s3/mod.rs` |
| - | The LDAP client has no paged search, follows no referrals and takes one server URL, so there is no failover | `crates/rustryx-auth/src/ldap/config.rs` |
| - | The structured group settings of a blob store have no column; a definition that carries them is refused | `crates/rustryx-db/src/repos/blob_store.rs` |
| - | The size of the disk is read for local stores only; an S3 store reports the room in its quota as available, nothing without a quota, and never a total | `crates/rustryx-server/src/wiring/repositories/stores.rs` (`local_disk`) |
| - | An upload refused by the write policy or a taken path is counted, not audited (deliberate, see the comment) | `crates/rustryx-format-core/src/hosted/upload.rs` |
| - | No setting caps concurrent downloads; the in-flight limit covers requests | `crates/rustryx-config/src/schema/limits.rs` |
| - | The LDAP filter builder has no fuzz target; only the Maven, pub and raw formats have fuzz crates | `crates/rustryx-auth/src/ldap` |
| - | The advisory RUSTSEC-2023-0071 is an exception until 2027-01-22 | `deny.toml` |
| - | There is no `.pre-commit-config.yaml` | repository root |
| - | OTLP export is tested only up to building the exporter, never against a collector | `crates/rustryx-observability/src/otlp.rs` |
| - | The chart has not been verified on a live cluster (probes, hook order, network policy, autoscaling). The code cannot show whether that changed | `deploy/helm` |
