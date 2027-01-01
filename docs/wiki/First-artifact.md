# Publish your first artifact

Use the [local Compose registry](Quickstart.md), not the browser mock.
This example creates a hosted raw repository and verifies a small file without
installing a package client. Run the commands in the same shell with `curl`.

The example assumes a fresh development stack with the `default` blob store.
The individual endpoints have tests, but the full Compose and S3 sequence
has not been verified end to end.

## 1. Create a repository

The blob store holds bytes. It does not create a repository for you.
Use the compatibility API to create `demo-raw` once:

```bash
base=http://localhost:8081
curl -fsS -i -u admin \
  -H 'Content-Type: application/json' \
  -d '{"name":"demo-raw","storage":{"blobStoreName":"default"}}' \
  "$base/service/rest/v1/repositories/raw/hosted"
```

When curl prompts, enter the local test password `admin-test-only-0123456789`.
Expect `201 Created`. If the name already exists, confirm it is your hosted
raw repository before continuing. Do not overwrite someone else's data.

## 2. Upload a file

Use the repository endpoint for bytes, not the management API. Give each run
a distinct path so a second upload does not replace the first.

```bash
work=$(mktemp -d)
url="$base/repository/demo-raw/examples/$(basename "$work")/hello.txt"
printf 'Hello from Rustryx!\n' > "$work/hello.txt"
curl -fsS -i -u admin -T "$work/hello.txt" "$url"
```

Expect `201 Created` for the new path. A `405` can mean that you targeted
a group, proxy or directory instead of a hosted file.

## 3. Verify the download

```bash
curl -fsS -u admin "$url" -o "$work/download.txt" &&
  cmp "$work/hello.txt" "$work/download.txt" &&
  echo 'Verified: identical files'
```

The message appears only when both files match byte for byte. The uploaded
artifact remains in `demo-raw`. For a directory listing, request a path ending
in `/`, such as `/repository/demo-raw/examples/`.

[Raw protocol reference](../format-raw.md) · [Other formats](Repositories.md) · [Troubleshooting](Operations.md)
