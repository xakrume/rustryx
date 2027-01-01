# Rustryx guides

Rustryx hosts private packages and caches upstream dependencies. A Rust server
serves the registry and web UI, PostgreSQL tracks metadata, and a local disk
or S3-compatible store holds the files.

**New here?** [Start a local instance](Quickstart.md), then
[publish your first artifact](First-artifact.md). You can also try the
interface without running a database.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../images/screens/home-dark.png">
  <img src="../images/screens/home-light.png" alt="Rustryx dashboard with sample data">
</picture>

## Choose your next step

- **Connect a build:** [Choose between hosted, proxy and group repositories](Repositories.md) and check which formats support your workflow.
- **Operate a node:** [Check readiness and troubleshoot startup](Operations.md). A live process does not necessarily mean the registry is ready.
- **Integrate an application:** Read the [HTTP conventions](../api-conventions.md) and [OpenAPI contract](../openapi/rustryx-api-v1.yaml).
- **Contribute:** Start with the [workspace rules and checks](../../CONTRIBUTING.md).

Rustryx is pre-release. The [compatibility matrix](../parity-compat.md)
distinguishes implemented features from partial support and planned work.
