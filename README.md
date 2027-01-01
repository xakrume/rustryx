# Rustryx

A self-hosted artifact manager for teams that want their packages, images and
charts on infrastructure they run. One Rust service stores the bytes, answers
the package clients you already use, and keeps the metadata in PostgreSQL.

![Home](docs/images/screens/home-light.png)

Hosted, proxy and group repositories for maven2, Helm, raw files and Pub (Dart
and Flutter). npm, PyPI, Docker and OCI, RPM, APT and APK are served in part:
see [Status](#status). Sign-in is local, or through Keycloak (OIDC) and LDAP,
with roles taken from groups. Nodes keep their state in PostgreSQL and the blob
store; a setup with several nodes has no test yet. Blobs live on local disk or
on an S3 API. The local stack uses [SeaweedFS](https://github.com/seaweedfs/seaweedfs).

License: MIT. The implementation is clean-room. It follows public protocol
specifications and the public compat v1 REST API contract, not the source,
schema or documentation of any other artifact manager.

The pictures below show the mock build of the web UI, filled with the same
fixture data the unit tests use, so you can click through the product before a
database is running.

## Status

Under construction (phase 1), no release yet. The state of every phase 1
capability, with its evidence in the code, is in
[docs/parity-compat.md](docs/parity-compat.md); `sh docs/check-parity.sh` checks
that table. Known gaps are in [docs/core-gaps.md](docs/core-gaps.md).

| Formats | State |
|---|---|
| Maven, Helm (classic index), raw, Pub | hosted, proxy and group work |
| npm | hosted works; proxy and group have unit tests only; `npm login` works with a local or LDAP password |
| PyPI | implemented, but no test uploads, downloads or proxies a file |
| Docker and OCI | pull, single-request push and chunked push work on local and S3 stores; proxy and group are untested |
| RPM, APT, APK | served by `rustryx-format-raw` as plain file trees, with an administrator action that syncs a proxy; no index generation, signing or metadata merge. A local Yum test downloads through a proxy and a group. CI has no end-to-end `dnf`, `apt-get` or `apk` scenario. |

Not there yet, among others: cleanup policies are stored but not executed,
scheduled tasks have no handlers, garbage collection is started by hand, and
users, roles, privileges, content selectors and routing rules are read-only in
the API. A browser session after a Keycloak login ends after five minutes.

## What you can do with it

* Publish and proxy Maven, Helm charts, raw files and Pub. Publish npm packages.
  The other formats work in part, see [Status](#status).
* Group several repositories behind one URL and keep a hosted copy next to a proxy.
* Sign in with a local account, Keycloak or LDAP. Map groups to roles.
* Store blobs on disk or on S3. The S3 store is tested against SeaweedFS.
* Stream uploads and downloads. A node does not hold a whole artifact in memory.
* Call a part of the compat v1 REST API: status, repositories (list, read, create,
  delete), component list and search. Upload, assets and security are not there.

![Repositories with the storage map](docs/images/screens/repositories-light.png)

## Try the interface

The UI is a React application. The mock mode needs Node 22 and no backend.

```
cd ui
npm ci
npm run mock
```

Open <http://127.0.0.1:5173/login>. The mock password for every fixture account
is `mock-password` (for example user `admin` or `alice`). That password exists
only in the browser mock. It is not a credential of a running server.

![Sign in](docs/images/screens/login-light.png)

A production build of the same UI is embedded in the `rustryx` binary. The
`ui` job in CI typechecks, lints and tests it.

## Screens

The pictures in this file come from the mock mode, so the data in them is made up.

![Repositories in the dark theme](docs/images/screens/repositories-dark.png)

![Repository overview](docs/images/screens/repository-overview-light.png)

<details>
<summary>All screens in the light and the dark theme</summary>

| Screen | Light | Dark |
| --- | --- | --- |
| Home | ![Home, light theme](docs/images/screens/home-light.png) | ![Home, dark theme](docs/images/screens/home-dark.png) |
| Home on a phone | ![Home on a phone, light theme](docs/images/screens/home-mobile-light.png) | ![Home on a phone, dark theme](docs/images/screens/home-mobile-dark.png) |
| Navigation drawer on a phone | ![Navigation drawer on a phone, light theme](docs/images/screens/drawer-light.png) | ![Navigation drawer on a phone, dark theme](docs/images/screens/drawer-dark.png) |
| Collapsed sidebar | ![Collapsed sidebar, light theme](docs/images/screens/sidebar-collapsed-light.png) | ![Collapsed sidebar, dark theme](docs/images/screens/sidebar-collapsed-dark.png) |
| Command palette | ![Command palette, light theme](docs/images/screens/palette-light.png) | ![Command palette, dark theme](docs/images/screens/palette-dark.png) |
| User menu | ![User menu, light theme](docs/images/screens/user-menu-light.png) | ![User menu, dark theme](docs/images/screens/user-menu-dark.png) |
| Sign in | ![Sign in, light theme](docs/images/screens/login-light.png) | ![Sign in, dark theme](docs/images/screens/login-dark.png) |
| Repositories | ![Repositories, light theme](docs/images/screens/repositories-light.png) | ![Repositories, dark theme](docs/images/screens/repositories-dark.png) |
| Row menu of a repository | ![Row menu of a repository, light theme](docs/images/screens/row-menu-light.png) | ![Row menu of a repository, dark theme](docs/images/screens/row-menu-dark.png) |
| Repository overview | ![Repository overview, light theme](docs/images/screens/repository-overview-light.png) | ![Repository overview, dark theme](docs/images/screens/repository-overview-dark.png) |
| Repository components | ![Repository components, light theme](docs/images/screens/repository-components-light.png) | ![Repository components, dark theme](docs/images/screens/repository-components-dark.png) |
| Repository settings | ![Repository settings, light theme](docs/images/screens/repository-settings-light.png) | ![Repository settings, dark theme](docs/images/screens/repository-settings-dark.png) |
| Create repository | ![Create repository, light theme](docs/images/screens/repository-new-light.png) | ![Create repository, dark theme](docs/images/screens/repository-new-dark.png) |
| Search | ![Search, light theme](docs/images/screens/search-light.png) | ![Search, dark theme](docs/images/screens/search-dark.png) |
| Upload | ![Upload, light theme](docs/images/screens/upload-light.png) | ![Upload, dark theme](docs/images/screens/upload-dark.png) |
| Users | ![Users, light theme](docs/images/screens/users-light.png) | ![Users, dark theme](docs/images/screens/users-dark.png) |
| Roles | ![Roles, light theme](docs/images/screens/roles-light.png) | ![Roles, dark theme](docs/images/screens/roles-dark.png) |
| API tokens | ![API tokens, light theme](docs/images/screens/tokens-light.png) | ![API tokens, dark theme](docs/images/screens/tokens-dark.png) |
| Blob stores | ![Blob stores, light theme](docs/images/screens/blob-stores-light.png) | ![Blob stores, dark theme](docs/images/screens/blob-stores-dark.png) |
| Tasks | ![Tasks, light theme](docs/images/screens/tasks-light.png) | ![Tasks, dark theme](docs/images/screens/tasks-dark.png) |
| Audit log | ![Audit log, light theme](docs/images/screens/audit-light.png) | ![Audit log, dark theme](docs/images/screens/audit-dark.png) |
| System status | ![System status, light theme](docs/images/screens/status-light.png) | ![System status, dark theme](docs/images/screens/status-dark.png) |
| Settings | ![Settings, light theme](docs/images/screens/settings-light.png) | ![Settings, dark theme](docs/images/screens/settings-dark.png) |

</details>

## Run the services

PostgreSQL 16, Redis 7, SeaweedFS, Keycloak and OpenLDAP, all bound to
`127.0.0.1`, with public test passwords:

```
cd deploy/compose
docker compose up -d
docker compose ps
```

`seaweedfs-init` and `certs` exit 0 after they finish. That is success.
SeaweedFS S3 is `http://127.0.0.1:8333` (bucket `rustryx-blobs`, key
`rustryx-seaweed`, secret `seaweed-test-only-secret`). The filer UI is
`http://127.0.0.1:8888`. Details, including every test password, are in
[docs/local-development.md](docs/local-development.md).

```
docker compose --profile rustryx up --build   # also build and run rustryx
docker compose down -v                        # stop and delete the data
```

The server listens on <http://127.0.0.1:8081>. The bootstrap administrator is
`admin` / `admin-test-only-0123456789`. Do not reuse any of these values
outside a developer machine, and do not publish the compose ports.

## Credentials in this repository

There is no production key, cloud token or private signing key in the tree.
What you will find, on purpose:

* `deploy/compose/.env.example` and the Keycloak realm: passwords and client
  secrets whose names end in `test-only` or `TEST-ONLY`. They are fixtures.
* `ci/cosign.pub`: a public verification key, not a private key.
* PEM blocks inside tests and the OpenAPI examples: short stand-ins
  (`AAAA`, `...`), not real keys.

Create `deploy/compose/.env` (git-ignored) when a local value must differ.
Never commit a real secret. The supply-chain rules are in
[docs/supply-chain.md](docs/supply-chain.md).

## Workspace

| Crate | Purpose |
|---|---|
| `rustryx-core` | domain types, ports (traits), errors |
| `rustryx-config` | configuration loading and validation |
| `rustryx-observability` | tracing, metrics, OTLP |
| `rustryx-db` | PostgreSQL: migrations and port implementations |
| `rustryx-blob` | local disk and S3 blob stores |
| `rustryx-auth` | local, API token, OIDC and LDAP authentication, group resolution |
| `rustryx-rbac` | privileges, roles, content selectors, authorization |
| `rustryx-format-core` | shared hosted, proxy and group pipeline |
| `rustryx-format-{maven,npm,pypi,oci,helm,pub}` | one crate per package format; `oci` serves Docker and OCI |
| `rustryx-format-raw` | raw files, and RPM, APT and APK as file trees |
| `rustryx-api` | axum router, middleware, error envelope, probes, sessions and sign-in routes |
| `rustryx-tasks` | empty; the scheduler and the garbage collector are in `rustryx-server` |
| `rustryx-server` | the `rustryx` binary (`serve`, `migrate`, `print-config`): wiring, native and compat v1 REST API, background jobs |
| `rustryx-testkit` | in-memory ports and fixtures for tests |
| `rustryx-testserver` | in-process HTTP server for tests with real package clients |
| `ui` | the web UI embedded by the server |

## Source

* GitHub: <https://github.com/xakrume/rustryx>
* GitLab: <https://gitlab.xakru.me/rustryx/rustryx> (group `rustryx`)

GitLab runs the full check list in `.gitlab-ci.yml` on merge requests, the
default branch, and version tags. The job table is in
[docs/ci-and-release.md](docs/ci-and-release.md).

## More documentation

| Guide | What it covers |
|---|---|
| [docs/local-development.md](docs/local-development.md) | compose stack, fixtures, TLS |
| [docs/config.md](docs/config.md) | every configuration key |
| [docs/blob.md](docs/blob.md) | local and S3 blob stores, SeaweedFS test |
| [docs/ci-and-release.md](docs/ci-and-release.md) | GitHub Actions and GitLab CI |
| [docs/ui-architecture.md](docs/ui-architecture.md) | how the web UI is built |
| [CONTRIBUTING.md](CONTRIBUTING.md) | workspace rules for a change |
