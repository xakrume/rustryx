# Operations and troubleshooting

## Is the registry ready?

From `deploy/compose` on the development machine:

```bash
docker compose --profile rustryx ps -a
curl -i http://127.0.0.1:8081/healthz
curl -i http://127.0.0.1:8081/readyz
```

- **Connection refused:** check that you started the `rustryx` profile.
  The default Compose command starts dependencies only. Inspect
  `docker compose --profile rustryx logs --tail 60 rustryx rustryx-migrate`.
- **`/healthz` returns 200 but `/readyz` returns 503:** the HTTP process is
  alive. Check PostgreSQL, the migration job and whether the node is draining.
  Readiness results are cached for two seconds.
- **Ready, but uploads fail:** readiness does not guarantee access to S3.
  Check the `seaweedfs` service and `seaweedfs-init` job, the bucket name and
  the [storage configuration](../blob.md). Check that the target is hosted.
- **A job exited with code 0:** `certs`, `seaweedfs-init` and `rustryx-migrate`
  are one-shot jobs. They should finish, not stay running.
- **Browser sign-in fails:** use `http://localhost:8081` for the Compose UI,
  matching the configured base URL. The browser demo runs separately on port
  5173. Its password does not work on the server.

## Running the binary directly

`rustryx print-config` shows the effective configuration with secrets redacted.
Environment variables override YAML, which overrides defaults. For example,
`RUSTRYX_SERVER_BASE_URL` sets `server.base_url`. Exit code 78 indicates a
configuration error; check the reported key before restarting.

`rustryx serve` does not migrate PostgreSQL. For a new deployment, configure
the intended database, review the [database guide](../db.md), then run
`rustryx migrate` before serving. Compose runs this as a separate job.

## Further reading

[Server lifecycle](../server.md) · [Configuration](../config.md) ·
[OIDC](../oidc.md) · [LDAP](../ldap.md) · [Roles](../rbac.md) ·
[Runbook](../runbook.md) · [Back to guides](Home.md)
