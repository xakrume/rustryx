# Quickstart

Clone the project once. Both paths below start in the repository root.

```bash
git clone https://github.com/xakrume/rustryx.git
cd rustryx
```

## Explore the UI without a server

With Node.js 22 or later and npm installed:

```bash
cd ui
npm ci
npm run mock -- --host 127.0.0.1 --port 5173 --strictPort
```

Open [the login page](http://127.0.0.1:5173/login). Use `admin` or `alice`
with `mock-password`. Try searching for a component and opening its repository.
The data lives in the browser mock. Package clients cannot publish to this port.
Press Ctrl+C to stop the demo and `cd ..` to return to the root.

## Run a local registry

Use Docker with Compose v2. The development stack ships with **public test
passwords**. Keep the ports on loopback and do not use these settings in production.

```bash
cd deploy/compose
docker compose --profile rustryx up -d --build
docker compose --profile rustryx ps -a
```

The first build can take several minutes. Once the server starts, check readiness:

```bash
curl -fsS http://127.0.0.1:8081/readyz
```

Expect HTTP 200. Open [the registry](http://localhost:8081) and sign in as
`admin` with `admin-test-only-0123456789` on a fresh stack.
If the probe fails, follow [startup troubleshooting](Operations.md).

**Next:** [Publish and download a file](First-artifact.md).

## Stop without deleting volumes

From `deploy/compose`:

```bash
docker compose --profile rustryx down
```

For port assignments, local TLS certificates and fixture accounts, see the
[Compose reference](../local-development.md).
