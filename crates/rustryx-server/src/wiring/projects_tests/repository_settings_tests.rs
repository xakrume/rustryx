//! Who sees how a repository is configured: an administrator all of it, any other caller none
//! of it, in the list, in the detail and in the list of a project alike.

use http::StatusCode;
use rustryx_core::Secret;
use rustryx_core::model::{RepoFormat, RepoType, Repository, UpstreamAuth};
use rustryx_core::names::RepoName;
use rustryx_core::ports::RepositoryRepo;
use rustryx_testkit::fixtures::{BLOB_STORE_ID, PROXY_REMOTE_URL, blob_store_def, repository};
use serde_json::{Value, json};

use super::node::{Node, Projects, Reply, get, item, node, post, setup};

/// The keys only an administrator gets.
const SETTINGS: [&str; 10] = [
    "blob_store_id",
    "quota_bytes",
    "cleanup_policy_ids",
    "routing_rule_id",
    "proxy",
    "group",
    "format_config",
    "blob_store",
    "cleanup_policies",
    "routing_rule",
];

/// The keys every caller who may browse the repository gets.
const VISIBLE: [&str; 15] = [
    "id",
    "name",
    "format",
    "repo_type",
    "write_policy",
    "allow_anonymous",
    "online",
    "created_at",
    "updated_at",
    "url",
    "stats",
    "health",
    "permissions",
    "upstream",
    "anonymous_effective",
];

const UPSTREAM_HOST: &str = "upstream.example.test";
const UPSTREAM_USER: &str = "marker-reader";
const UPSTREAM_PASSWORD: &str = "marker-password";
const REPOSITORIES: &str = "/api/v1/repositories";

async fn create_in(node: &Node, project: &str, repository: &Repository) {
    RepositoryRepo::create(&node.store, repository)
        .await
        .expect("repository");
    let uri = format!("/api/v1/projects/{project}/repositories");
    let body = json!({ "name": repository.name });
    let reply = post(node, &uri, Some("admin"), &body).await;
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.text());
}

fn proxy(name: &str) -> Repository {
    let mut proxy = repository(name, RepoFormat::Raw, RepoType::Proxy);
    let config = proxy.proxy.as_mut().expect("proxy settings");
    config.auth = Some(UpstreamAuth {
        username: UPSTREAM_USER.to_owned(),
        password: Secret::new(UPSTREAM_PASSWORD),
    });
    proxy
}

/// The projects of [`setup`]. The public one also holds the proxy `vendor-raw` and the group
/// `bundle-raw` with the members `open-raw` and `secret-raw`, the private one the proxy
/// `inner-raw`.
async fn configured() -> (Node, Projects) {
    let node = node(true).await;
    let ids = setup(&node).await;
    create_in(&node, &ids.open, &proxy("vendor-raw")).await;
    create_in(&node, &ids.secret, &proxy("inner-raw")).await;
    let mut group = repository("bundle-raw", RepoFormat::Raw, RepoType::Group);
    group.group.as_mut().expect("group settings").members = ["open-raw", "secret-raw"]
        .map(|name| RepoName::parse(name).expect("name"))
        .to_vec();
    create_in(&node, &ids.open, &group).await;
    (node, ids)
}

/// The repository has the keys for every caller and none of the settings, not even as `null`.
fn assert_without_settings(view: &Value, context: &str) {
    let view = view.as_object().expect("repository object");
    for key in VISIBLE {
        assert!(view.contains_key(key), "{context}: {key} is missing");
    }
    for key in SETTINGS {
        assert!(!view.contains_key(key), "{context}: {key} is shown");
    }
    assert_eq!(view["permissions"]["admin"], false, "{context}");
}

fn assert_no_upstream(reply: &Reply, context: &str) {
    let text = reply.text();
    for secret in [UPSTREAM_HOST, UPSTREAM_USER, UPSTREAM_PASSWORD] {
        assert!(!text.contains(secret), "{context}: {secret} in {text}");
    }
}

/// Reads `name` in the detail and in the list and expects no settings in either.
async fn assert_hidden_everywhere(node: &Node, name: &str, who: Option<&str>) -> [Reply; 2] {
    let detail = get(node, &format!("{REPOSITORIES}/{name}"), who).await;
    assert_eq!(detail.status, StatusCode::OK, "{who:?}: {}", detail.text());
    assert_eq!(detail.json()["name"], name, "{who:?}");
    assert_without_settings(&detail.json(), &format!("detail for {who:?}"));

    let list = get(node, REPOSITORIES, who).await;
    assert_eq!(list.status, StatusCode::OK, "{who:?}: {}", list.text());
    assert_without_settings(item(&list.json(), name), &format!("list for {who:?}"));
    [detail, list]
}

#[tokio::test]
async fn must_not_show_proxy_settings_to_a_caller_who_is_no_administrator() {
    let (node, _) = configured().await;
    // `other` administers the project of the proxy, which is not the node.
    for who in ["nobody", "other"] {
        for reply in assert_hidden_everywhere(&node, "vendor-raw", Some(who)).await {
            assert_no_upstream(&reply, who);
        }
    }
}

#[tokio::test]
async fn must_not_show_proxy_settings_to_an_anonymous_caller() {
    let (node, _) = configured().await;
    for reply in assert_hidden_everywhere(&node, "vendor-raw", None).await {
        assert_no_upstream(&reply, "anonymous");
    }
}

#[tokio::test]
async fn must_not_name_a_group_member_the_caller_may_not_browse() {
    let (node, _) = configured().await;
    for who in [None, Some("nobody")] {
        let member = get(&node, &format!("{REPOSITORIES}/secret-raw"), who).await;
        assert_eq!(member.status, StatusCode::NOT_FOUND, "{who:?}");
        for reply in assert_hidden_everywhere(&node, "bundle-raw", who).await {
            let text = reply.text();
            assert!(!text.contains("secret-raw"), "{who:?}: {text}");
        }
    }
}

#[tokio::test]
async fn must_not_show_settings_in_the_repositories_of_a_project() {
    let (node, ids) = configured().await;
    let uri = format!("/api/v1/projects/{}/repositories", ids.secret);
    // `padmin` is the administrator of this project, which is not enough.
    for who in ["guest", "dev", "maint", "padmin"] {
        let reply = get(&node, &uri, Some(who)).await;
        assert_eq!(reply.status, StatusCode::OK, "{who}: {}", reply.text());
        let page = reply.json();
        for name in ["inner-raw", "secret-raw"] {
            assert_without_settings(item(&page, name), who);
        }
        assert_no_upstream(&reply, who);
    }
}

#[tokio::test]
async fn an_administrator_sees_the_settings_without_the_password() {
    let (node, ids) = configured().await;
    let of_project = format!("/api/v1/projects/{}/repositories", ids.open);
    let detail = get(&node, &format!("{REPOSITORIES}/vendor-raw"), Some("admin")).await;
    let list = get(&node, REPOSITORIES, Some("admin")).await;
    let project = get(&node, &of_project, Some("admin")).await;
    for reply in [&detail, &list, &project] {
        assert_eq!(reply.status, StatusCode::OK, "{}", reply.text());
        assert!(!reply.text().contains(UPSTREAM_PASSWORD));
    }
    let (list, project) = (list.json(), project.json());
    for view in [
        &detail.json(),
        item(&list, "vendor-raw"),
        item(&project, "vendor-raw"),
    ] {
        let keys = view.as_object().expect("repository object");
        for key in SETTINGS.iter().chain(&VISIBLE) {
            assert!(keys.contains_key(*key), "{key} is missing");
        }
        assert_eq!(view["proxy"]["remote_url"], PROXY_REMOTE_URL);
        assert_eq!(view["proxy"]["auth"]["username"], UPSTREAM_USER);
        assert_eq!(view["proxy"]["auth"]["password_set"], true);
        assert_eq!(view["group"], Value::Null);
        assert_eq!(view["blob_store_id"], json!(BLOB_STORE_ID));
        assert_eq!(view["blob_store"]["name"], blob_store_def().name);
        assert_eq!(view["cleanup_policy_ids"], json!([]));
        assert_eq!(view["format_config"], json!({}));
    }
    let members = json!(["open-raw", "secret-raw"]);
    assert_eq!(item(&list, "bundle-raw")["group"]["members"], members);
    assert_eq!(item(&project, "bundle-raw")["group"]["members"], members);
}
