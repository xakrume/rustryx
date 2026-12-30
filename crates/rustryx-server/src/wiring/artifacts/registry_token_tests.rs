//! Who may ask `/v2/token` for a bearer: a login, an API token or a session, never the holder of a
//! bearer. Over HTTP, on the node of `registry_node`.

use std::time::Duration;

use http::StatusCode;
use rustryx_auth::tokens::{TokenSpec, create_token};
use rustryx_core::model::{GroupConfig, RepoFormat, RepoType};
use rustryx_core::names::RepoName;
use rustryx_core::ports::{ComponentRepo, RepositoryRepo};
use rustryx_testkit::fixtures::repository;
use time::macros::datetime;

use super::registry_bearer_tests::revoke;
use super::registry_node::{Node, PASSWORD, Reply, account, node, nodes};

const ASK: &str = "/v2/token?service=rustryx";
const ASK_FOR_THE_IMAGE: &str = "/v2/token?service=rustryx&scope=repository:images/app:pull,push";
const ASK_FOR_ANOTHER_IMAGE: &str = "/v2/token?service=rustryx&scope=repository:images/other:pull";
const ASK_FOR_THE_CATALOG: &str = "/v2/token?service=rustryx&scope=registry:catalog:*";
/// A read of the other image, and of the catalog. The bearer of [`Node::login`] opens neither.
const ANOTHER_IMAGE: &str = "/v2/images/other/tags/list";
const CATALOG: &str = "/v2/_catalog";

/// The header a docker client makes of a login.
pub(super) fn basic(username: &str, password: &str) -> String {
    let request = reqwest::Client::new()
        .get("http://node.test/")
        .basic_auth(username, Some(password))
        .build()
        .expect("request");
    let header = &request.headers()["authorization"];
    header.to_str().expect("text").to_owned()
}

fn bearer_of(reply: &Reply) -> &str {
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.body);
    reply.body["token"].as_str().expect("token")
}

/// The one answer that sends the caller back to its login. It has no token and no scope.
fn assert_sign_in_again(reply: &Reply, case: &str) {
    assert_eq!(reply.status, StatusCode::UNAUTHORIZED, "{case}");
    assert_eq!(
        reply.challenge.as_deref(),
        Some(r#"Basic realm="rustryx""#),
        "{case}"
    );
    let expected = serde_json::json!({ "errors": [{
        "code": "UNAUTHORIZED",
        "message": "sign in again to get a token",
    }] });
    assert_eq!(reply.body, expected, "{case}");
}

async fn assert_bearer_gets_nothing(node: &Node, bearer: &str) {
    for uri in [
        ASK,
        ASK_FOR_THE_IMAGE,
        ASK_FOR_ANOTHER_IMAGE,
        ASK_FOR_THE_CATALOG,
        "/v2/token?service=rustryx&scope=repository:no-such-repository/app:pull",
        "/v2/token?service=another&scope=nonsense",
    ] {
        let reply = node.send("GET", uri, Some(bearer), "").await;
        assert_sign_in_again(&reply, uri);
    }
}

#[tokio::test]
async fn must_not_issue_a_bearer_to_the_holder_of_a_bearer() {
    for node in nodes().await {
        let token = node.api_token(Duration::from_hours(1)).await;
        for secret in [PASSWORD, token.secret.expose()] {
            let bearer = node.login(secret).await;
            assert_bearer_gets_nothing(&node, &bearer).await;
            // It is still good for what it was issued for.
            node.assert_works(&bearer).await;
        }
    }
}

#[tokio::test]
async fn must_not_issue_a_bearer_to_the_holder_of_an_anonymous_bearer() {
    let node = node().await;
    let reply = node.send("GET", ASK, None, "").await;
    assert_bearer_gets_nothing(&node, bearer_of(&reply)).await;
}

/// A bearer carries less than the rights of its user. Asking with it must not give the rest.
#[tokio::test]
async fn must_not_widen_a_bearer_to_another_image_or_to_the_catalog() {
    let node = node().await;
    let bearer = node.login(PASSWORD).await;
    for (ask, closed) in [
        (ASK_FOR_ANOTHER_IMAGE, ANOTHER_IMAGE),
        (ASK_FOR_THE_CATALOG, CATALOG),
    ] {
        let reply = node.send("GET", closed, Some(&bearer), "").await;
        assert_eq!(reply.status, StatusCode::UNAUTHORIZED, "{closed}");
        let reply = node.send("GET", ask, Some(&bearer), "").await;
        assert_sign_in_again(&reply, ask);
        // The login of the same user does get it.
        let login = basic("alice", PASSWORD);
        let reply = node.send_as("GET", ask, Some(&login), "").await;
        let reply = node.send("GET", closed, Some(bearer_of(&reply)), "").await;
        assert_ne!(reply.status, StatusCode::UNAUTHORIZED, "{closed}");
    }
}

#[tokio::test]
async fn an_api_token_and_a_session_still_get_a_bearer_with_a_bearer_header() {
    for node in nodes().await {
        let token = node.api_token(Duration::from_hours(1)).await;
        for credential in [token.secret.expose(), &node.session()] {
            let reply = node
                .send("GET", ASK_FOR_THE_IMAGE, Some(credential), "")
                .await;
            node.assert_works(bearer_of(&reply)).await;
        }
    }
}

/// What a docker client sends: the API token as the password of the login.
#[tokio::test]
async fn a_docker_login_with_an_api_token_works_until_the_token_is_revoked() {
    for node in nodes().await {
        let token = node.api_token(Duration::from_hours(1)).await;
        let login = basic("alice", token.secret.expose());
        let reply = node
            .send_as("GET", ASK_FOR_THE_IMAGE, Some(&login), "")
            .await;
        let bearer = bearer_of(&reply);
        node.assert_works(bearer).await;

        revoke(&node, &token).await;
        node.assert_refused(bearer, "token_revoked").await;
        let reply = node
            .send_as("GET", ASK_FOR_THE_IMAGE, Some(&login), "")
            .await;
        assert_eq!(reply.status, StatusCode::UNAUTHORIZED);
        assert_eq!(reply.body["error"]["code"], "token_revoked");
    }
}

/// The password grant reads its body alone, whatever bearer the client sends along.
#[tokio::test]
async fn a_bearer_in_the_header_of_a_password_grant_does_not_change_whose_token_it_is() {
    let node = node().await;
    let bob = account(&node.store, &node.identity, "bob").await;
    let of_bob = create_token(&node.store, &node.clock, bob.id, TokenSpec::new("ci"))
        .await
        .expect("API token");
    let login = basic("bob", of_bob.secret.expose());
    let reply = node.send_as("GET", ASK, Some(&login), "").await;
    let bearer_of_bob = bearer_of(&reply);
    let form = |password: &str| {
        format!("grant_type=password&service=rustryx&username=alice&password={password}")
    };
    for header in [bearer_of_bob, of_bob.secret.expose()] {
        let reply = node
            .send("POST", "/v2/token", Some(header), &form(PASSWORD))
            .await;
        let claims = node.bearers.verify(bearer_of(&reply)).expect("claims");
        assert_eq!(claims.subject, "alice");
        assert_eq!(claims.subject_id, Some(node.alice.id));
        assert_eq!(claims.api_token_id, None);
        let reply = node
            .send("POST", "/v2/token", Some(header), &form("wrong"))
            .await;
        assert_eq!(reply.status, StatusCode::UNAUTHORIZED);
        assert_eq!(reply.body.get("token"), None);
    }
}

/// A bearer counts whole seconds, so in the last second of an API token there is none left to
/// issue: the token still signs in, and its holder is sent to sign in with another one.
#[tokio::test]
async fn an_api_token_in_its_last_second_gets_no_bearer() {
    let node = node().await;
    let token = node.api_token(Duration::from_secs(120)).await;
    let secret = token.secret.expose();
    let login = basic("alice", secret);
    let form = format!("grant_type=password&username=alice&password={secret}");
    node.clock.set(datetime!(2026-12-01 10:22:29.999999 UTC));
    let reply = node.send_as("GET", ASK, Some(&login), "").await;
    assert_eq!(reply.body["expires_in"], 1, "{}", reply.body);

    node.clock.set(datetime!(2026-12-01 10:22:30.1 UTC));
    node.assert_works(secret).await;
    let reply = node.send_as("GET", ASK, Some(&login), "").await;
    assert_sign_in_again(&reply, "Basic");
    let reply = node.send("GET", ASK, Some(secret), "").await;
    assert_sign_in_again(&reply, "Bearer");
    let reply = node.send("POST", "/v2/token", None, &form).await;
    assert_sign_in_again(&reply, "password grant");
}

/// A personal token that does not name a member cannot read that member, directly
/// or through the group, and a registry bearer issued from that token keeps the
/// same limit. A password login still reads the member through the group.
#[tokio::test]
async fn must_not_read_an_unnamed_member_through_the_group_or_a_registry_token() {
    let node = node().await;
    let first = repository("first", RepoFormat::Docker, RepoType::Hosted);
    let secret = repository("secret", RepoFormat::Docker, RepoType::Hosted);
    let mut group = repository("all", RepoFormat::Docker, RepoType::Group);
    group.group = Some(GroupConfig {
        members: vec![
            RepoName::parse("first").expect("name"),
            RepoName::parse("secret").expect("name"),
        ],
    });
    for repo in [&first, &secret, &group] {
        RepositoryRepo::create(&node.store, repo)
            .await
            .expect("repository");
    }
    ComponentRepo::find_or_create(
        &node.store,
        &rustryx_core::model::NewComponent::new(secret.id, RepoFormat::Docker, "app"),
    )
    .await
    .expect("image");

    let mut spec = TokenSpec::new("group-limit");
    spec.scopes = vec![
        "repo:all:read".into(),
        "repo:all:browse".into(),
        "repo:first:read".into(),
        "repo:first:browse".into(),
    ];
    let token = create_token(&node.store, &node.clock, node.alice.id, spec)
        .await
        .expect("API token");
    let secret_token = token.secret.expose();
    let direct = node
        .send("GET", "/v2/secret/app/tags/list", Some(secret_token), "")
        .await;
    assert_ne!(direct.status, StatusCode::OK, "{}", direct.body);
    let through_group = node
        .send("GET", "/v2/all/app/tags/list", Some(secret_token), "")
        .await;
    assert_eq!(
        through_group.status,
        StatusCode::NOT_FOUND,
        "{}",
        through_group.body
    );

    let form = format!(
        "grant_type=password&service=rustryx&username=alice&password={secret_token}\
         &scope=repository:all/app:pull"
    );
    let issued = node.send("POST", "/v2/token", None, &form).await;
    assert_eq!(issued.status, StatusCode::OK, "{}", issued.body);
    let bearer = issued.body["access_token"]
        .as_str()
        .or_else(|| issued.body["token"].as_str())
        .expect("token");
    let bearer_direct = node
        .send("GET", "/v2/secret/app/tags/list", Some(bearer), "")
        .await;
    assert_ne!(
        bearer_direct.status,
        StatusCode::OK,
        "{}",
        bearer_direct.body
    );
    let bearer_group = node
        .send("GET", "/v2/all/app/tags/list", Some(bearer), "")
        .await;
    assert_eq!(
        bearer_group.status,
        StatusCode::NOT_FOUND,
        "{}",
        bearer_group.body
    );

    let password_form = "grant_type=password&service=rustryx&username=alice&password=".to_owned()
        + PASSWORD
        + "&scope=repository:all/app:pull";
    let password_issued = node.send("POST", "/v2/token", None, &password_form).await;
    assert_eq!(
        password_issued.status,
        StatusCode::OK,
        "{}",
        password_issued.body
    );
    let password_bearer = password_issued.body["access_token"]
        .as_str()
        .or_else(|| password_issued.body["token"].as_str())
        .expect("token");
    let allowed = node
        .send("GET", "/v2/all/app/tags/list", Some(password_bearer), "")
        .await;
    assert_eq!(allowed.status, StatusCode::OK, "{}", allowed.body);
}

fn blob_digest(body: &str) -> String {
    use sha2::{Digest, Sha256};
    use std::fmt::Write;
    let mut hex = String::new();
    for byte in Sha256::digest(body.as_bytes()) {
        let _ = write!(hex, "{byte:02x}");
    }
    format!("sha256:{hex}")
}

async fn password_bearer(node: &Node, scope: &str) -> String {
    let form = format!(
        "grant_type=password&service=rustryx&username=alice&password={PASSWORD}&scope={scope}"
    );
    let issued = node.send("POST", "/v2/token", None, &form).await;
    assert_eq!(issued.status, StatusCode::OK, "{}", issued.body);
    issued.body["access_token"]
        .as_str()
        .or_else(|| issued.body["token"].as_str())
        .expect("token")
        .to_owned()
}

/// A registry bearer opens only the image and the action it was issued for. The path is
/// read the way the engine reads it, and a mount needs pull on `from`.
#[tokio::test]
async fn must_not_let_a_registry_bearer_exceed_its_grants() {
    let node = node().await;
    let vault = repository("vault", RepoFormat::Docker, RepoType::Hosted);
    RepositoryRepo::create(&node.store, &vault)
        .await
        .expect("vault");

    let body = "layer-bytes";
    let digest = blob_digest(body);
    let writer = password_bearer(&node, "repository:images/app:pull,push").await;
    let pushed = node
        .send(
            "POST",
            &format!("/v2/images/app/blobs/uploads/?digest={digest}"),
            Some(&writer),
            body,
        )
        .await;
    assert_eq!(pushed.status, StatusCode::CREATED, "{}", pushed.body);

    let pull = password_bearer(&node, "repository:images/app:pull").await;
    let plain_delete = node
        .send(
            "DELETE",
            &format!("/v2/images/app/blobs/{digest}"),
            Some(&pull),
            "",
        )
        .await;
    assert_eq!(plain_delete.status, StatusCode::UNAUTHORIZED);

    for uri in [
        format!("/v2/images/app/%62lobs/{digest}"),
        "/v2/images/app/%62lobs/%75ploads/".to_owned(),
        "/v2/images/other/%62lobs/%75ploads/".to_owned(),
        "/v2/images/app/manifests/x/blobs/uploads/".to_owned(),
    ] {
        let method = if uri.contains(&digest) {
            "DELETE"
        } else {
            "POST"
        };
        let reply = node.send(method, &uri, Some(&pull), "").await;
        assert_eq!(reply.status, StatusCode::UNAUTHORIZED, "{uri}");
    }
    let still = node
        .send(
            "GET",
            &format!("/v2/images/app/blobs/{digest}"),
            Some(&pull),
            "",
        )
        .await;
    assert_eq!(still.status, StatusCode::OK, "the layer must stay");

    let vault_writer = password_bearer(&node, "repository:vault/app:pull,push").await;
    let vault_pushed = node
        .send(
            "POST",
            &format!("/v2/vault/app/blobs/uploads/?digest={digest}"),
            Some(&vault_writer),
            body,
        )
        .await;
    assert_eq!(
        vault_pushed.status,
        StatusCode::CREATED,
        "{}",
        vault_pushed.body
    );

    let narrow = password_bearer(&node, "repository:images/app:pull,push").await;
    let other = "vault-only-layer";
    let other_digest = blob_digest(other);
    let vault_only = node
        .send(
            "POST",
            &format!("/v2/vault/app/blobs/uploads/?digest={other_digest}"),
            Some(&vault_writer),
            other,
        )
        .await;
    assert_eq!(
        vault_only.status,
        StatusCode::CREATED,
        "{}",
        vault_only.body
    );
    for query in [
        format!("mount={other_digest}&from=vault/app"),
        format!("mount={other_digest}&from=vault/app&from=images/app"),
        format!("mount={other_digest}&from=images/app&from=vault/app"),
    ] {
        let refused = node
            .send(
                "POST",
                &format!("/v2/images/app/blobs/uploads/?{query}"),
                Some(&narrow),
                "",
            )
            .await;
        assert_eq!(
            refused.status,
            StatusCode::ACCEPTED,
            "{query} {}",
            refused.body
        );
        let hidden = node
            .send(
                "GET",
                &format!("/v2/images/app/blobs/{other_digest}"),
                Some(&narrow),
                "",
            )
            .await;
        assert_eq!(
            hidden.status,
            StatusCode::NOT_FOUND,
            "{query} {}",
            hidden.body
        );
    }
}
