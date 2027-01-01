# Rustryx documentation

**[Start here](wiki/Home.md)** · [Quickstart](wiki/Quickstart.md) · [First artifact](wiki/First-artifact.md) · [UI gallery](screenshots.md)

Rustryx is in development. Check the [compatibility matrix](parity-compat.md)
and [known gaps](core-gaps.md) before relying on a feature in a pipeline.

## Use a registry

- [Choose a repository type and package format](wiki/Repositories.md)
- [Maven](format-maven.md) · [Helm charts](format-helm.md) · [Raw files](format-raw.md) · [Dart and Flutter](format-pub.md)
- [npm](format-npm.md) · [Python](format-pypi.md) · [Docker and OCI](format-oci.md)
- [HTTP API conventions](api-conventions.md) · [OpenAPI specification](openapi/rustryx-api-v1.yaml)

## Run a registry

- [Local Compose stack](local-development.md) · [Deploying with Helm](helm.md) · [Server lifecycle](server.md)
- [Configuration reference](config.md) · [Example YAML](../config.example.yaml) · [PostgreSQL](db.md) · [Blob storage](blob.md)
- [Authentication](auth-core.md) · [Keycloak and OIDC](oidc.md) · [LDAP](ldap.md) · [Roles and permissions](rbac.md)
- [Startup troubleshooting](wiki/Operations.md) · [Operator runbook](runbook.md) · [Service objectives](slo.md)

## Develop Rustryx

- [Contribution guide](../CONTRIBUTING.md) · [Repository request pipeline](format-core.md) · [UI architecture](ui-architecture.md)
- [Visual identity and operator trust](../DESIGN.md) · [Interface requirements](ui-design-brief.md)
- [Test fixtures](testkit.md) · [Test server](testserver.md) · [CI and releases](ci-and-release.md) · [Supply chain](supply-chain.md)

The [Wiki sources](wiki/) live alongside the reference guides. Update the
relevant guide and walkthrough together when changing a command or endpoint.
