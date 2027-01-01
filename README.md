<h1 align="center">
  <img src="docs/images/rustryx.svg" alt="Rustryx — Self-hosted artifact registry" width="100%">
</h1>

<p align="center">
  <strong>Publish private packages, cache upstream dependencies and serve both from one URL.</strong><br>
  One Rust service with an embedded React UI, PostgreSQL metadata and local or S3 storage.
</p>

<p align="center">
  <a href="#status"><img alt="Pre-release" src="https://img.shields.io/badge/status-pre--release-e8501a?style=flat-square"></a>
  <a href="https://github.com/xakrume/rustryx/stargazers"><img alt="GitHub stars" src="https://img.shields.io/github/stars/xakrume/rustryx?style=flat-square&amp;color=f59e0b"></a>
  <a href="https://github.com/xakrume/rustryx/forks"><img alt="GitHub forks" src="https://img.shields.io/github/forks/xakrume/rustryx?style=flat-square&amp;color=0284c7"></a>
  <a href="https://github.com/xakrume/rustryx/commits/main/"><img alt="Last commit" src="https://img.shields.io/github/last-commit/xakrume/rustryx/main?style=flat-square&amp;color=64748b"></a>
  <a href="https://github.com/xakrume/rustryx/actions/workflows/ci.yml"><img alt="GitHub CI" src="https://img.shields.io/github/actions/workflow/status/xakrume/rustryx/ci.yml?branch=main&amp;style=flat-square&amp;label=CI"></a>
  <a href="LICENSE"><img alt="MIT license" src="https://img.shields.io/badge/license-MIT-237864?style=flat-square"></a>
  <br>
  <a href="rust-toolchain.toml"><img alt="Rust 1.99" src="https://img.shields.io/badge/Rust-1.99-e8501a?style=flat-square&amp;logo=rust"></a>
  <a href="ui/package.json"><img alt="React 19" src="https://img.shields.io/badge/React-19-61dafb?style=flat-square&amp;logo=react"></a>
  <a href="ui/package.json"><img alt="TypeScript 5.9" src="https://img.shields.io/badge/TypeScript-5.9-3178c6?style=flat-square&amp;logo=typescript&amp;logoColor=white"></a>
  <a href="ui/package.json"><img alt="Vite 7" src="https://img.shields.io/badge/Vite-7-7953d2?style=flat-square&amp;logo=vite&amp;logoColor=white"></a>
  <a href="docs/db.md"><img alt="PostgreSQL 16" src="https://img.shields.io/badge/PostgreSQL-16-4169e1?style=flat-square&amp;logo=postgresql&amp;logoColor=white"></a>
  <a href="deploy/compose/services.yaml"><img alt="Redis 7" src="https://img.shields.io/badge/Redis-7-dc382d?style=flat-square&amp;logo=redis&amp;logoColor=white"></a>
  <a href="#run-the-services"><img alt="Docker Compose" src="https://img.shields.io/badge/Docker-Compose-2496ed?style=flat-square&amp;logo=docker&amp;logoColor=white"></a>
</p>

<p align="center">
  <a href="#try-the-interface"><strong>Try the UI</strong></a> ·
  <a href="#run-the-services"><strong>Run locally</strong></a> ·
  <a href="#status"><strong>Package formats</strong></a> ·
  <a href="docs/screenshots.md"><strong>Gallery</strong></a> ·
  <a href="docs/README.md"><strong>Documentation</strong></a>
</p>

<a href="docs/screenshots.md">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/images/screens/home-dark.png">
    <img src="docs/images/screens/home-light.png" alt="Rustryx home dashboard" width="100%">
  </picture>
</a>

<p align="center"><sub>Home dashboard with sample data · <a href="docs/screenshots.md">See all 23 screens in light and dark mode</a></sub></p>

## Try the interface

Explore repositories, search for a package or switch themes. The demo runs in
your browser with fixture data. You only need **Node.js 22+** and npm.

```bash
git clone https://github.com/xakrume/rustryx.git
cd rustryx/ui
npm ci
npm run mock -- --host 127.0.0.1 --port 5173 --strictPort
```

Open [the demo](http://127.0.0.1:5173/login) and sign in as `admin` or `alice`
with `mock-password`. These accounts work only in the browser demo.

## Run the services

For real uploads and downloads, run the development stack with Docker Compose.
From the **repository root**:

```bash
cd deploy/compose
docker compose --profile rustryx up -d --build
docker compose --profile rustryx ps
```

Open [Rustryx](http://localhost:8081) and sign in as `admin` with
`admin-test-only-0123456789`.

> [!WARNING]
> The stack uses public test credentials. Keep it on loopback and never reuse
> these values outside local development.

<details>
<summary>Services, storage and shutdown</summary>

Run `docker compose up -d` without the profile to start only PostgreSQL 16,
Redis 7, SeaweedFS, Keycloak and OpenLDAP. The `seaweedfs-init` and `certs`
jobs exit with code 0 when setup succeeds.

SeaweedFS exposes [S3](http://127.0.0.1:8333) and the [filer UI](http://127.0.0.1:8888).
See [local development](docs/local-development.md) for bucket settings and test credentials.

Stop the stack with `docker compose --profile rustryx down`. Add `-v` only
if you also want to delete the local volumes.

</details>

## How repositories work

For example, a Maven project can resolve internal libraries and public dependencies
through a single endpoint:

1. **Hosted** — publish your team's builds to a private repository.
2. **Proxy** — cache dependencies from an upstream such as Maven Central.
3. **Group** — point builds at one URL that reads from both repositories.

Rustryx streams uploads and downloads. Metadata lives in PostgreSQL and the
artifact bytes live on disk or in an S3-compatible store. Sign in locally,
through Keycloak (OIDC) or via LDAP, and map groups to roles.

## Status

**Phase 1 · No release yet.** Support varies by format.
See the [compatibility matrix](docs/parity-compat.md) for test evidence and
[known gaps](docs/core-gaps.md) for outstanding work.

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

Multi-node deployments are untested. The compat v1 REST API covers status,
repository listing, reads, creation and deletion, plus component listing and
search. Upload, assets and security are not implemented in that API.

## Documentation

Start with the [documentation index](docs/README.md) or follow the
[first artifact walkthrough](docs/wiki/First-artifact.md) to publish and verify a file.

* **Operate** — [Local development](docs/local-development.md) · [Configuration](docs/config.md) · [Blob storage](docs/blob.md)
* **Integrate** — [OpenAPI specification](docs/openapi/rustryx-api-v1.yaml) · [Compatibility matrix](docs/parity-compat.md)
* **Contribute** — [Contributor guide](CONTRIBUTING.md) · [UI architecture](docs/ui-architecture.md) · [CI and releases](docs/ci-and-release.md)

<details>
<summary>Workspace and crate map</summary>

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

</details>

<details>
<summary>Test credentials and supply chain</summary>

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

</details>

## Source

* GitHub: <https://github.com/xakrume/rustryx>
* GitLab: <https://gitlab.xakru.me/rustryx/rustryx> (group `rustryx`)

GitLab runs the full check list in `.gitlab-ci.yml` on merge requests, the
default branch, and version tags. The job table is in
[docs/ci-and-release.md](docs/ci-and-release.md).

## License

[MIT](LICENSE). Rustryx is a clean-room implementation based on public protocol
specifications and the public compat v1 REST API contract. It does not use the
source, schema or documentation of any other artifact manager.
