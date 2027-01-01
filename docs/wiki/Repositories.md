# Repositories and formats

## Pick the endpoint for your client

Suppose your team builds a Maven library and also depends on Maven Central.
Use three repositories with distinct jobs. The names below are examples,
not preconfigured repositories.

1. **Hosted** `team-releases` accepts your CI uploads. Point the publishing
   step at `/repository/team-releases/`.
2. **Proxy** `central-cache` fetches dependencies from the configured upstream
   on demand. The server stores a local copy for subsequent requests.
3. **Group** `team-public` exposes the hosted and proxy repositories behind
   `/repository/team-public/`. Use this URL for dependency resolution.

Publish to the hosted endpoint, not the group. Member order can affect reads:
for [raw files](../format-raw.md), the first member with a matching path wins.
See the [shared pipeline](../format-core.md) for caching and request handling.

## Check the format before switching CI

- [Maven](../format-maven.md), [classic Helm charts](../format-helm.md),
  [raw files](../format-raw.md) and [Pub](../format-pub.md) support all three repository types.
- [npm](../format-npm.md) supports hosted publishing. Proxy and group behavior
  has unit tests only.
- [Docker and OCI](../format-oci.md) use `/v2/` for registry traffic. Pull,
  single-request push and chunked push work on disk and S3. Proxy and group
  paths are untested.
- [PyPI](../format-pypi.md) has handlers but lacks end-to-end file transfer tests.
- RPM, APT and APK are file trees, not automatically generated or signed indexes.

Before migrating a pipeline, test the exact publish and install commands your
build uses. Consult the [compatibility matrix](../parity-compat.md) for evidence.

[Try a raw upload](First-artifact.md) · [Back to guides](Home.md)
