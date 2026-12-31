//! The contract and the node agree on which operations exist (API-01).
//!
//! `docs/openapi/rustryx-api-v1.yaml` is what the web UI is generated from. The node serves fewer
//! operations than it has, and the mock of the UI refuses the missing ones the way the node does:
//! it reads the list this module checks. This module assembles the node
//! without a database, reads the methods of every declared `/api/v1` route and compares them
//! with the operations of the contract:
//!
//! - an operation the node does not serve must be listed in
//!   `docs/openapi/deferred-operations.yaml`, under the issue that will mount it;
//! - a route the node serves under `/api/v1` must be an operation of the contract;
//! - a listed operation that the node serves, or that the contract no longer has, is stale.
//!
//! The methods of a route are not in its declaration (`RouteDecl` keeps the path and the
//! requirement), so they are read from the router: a request with a method no route knows is
//! answered 405 with `Allow`. The paths of the contract are not sent as requests:
//! `/content-selectors/validate` would be served by `/content-selectors/{selector_id}`, and a
//! handler answers 404 for a missing object with the same code as an unknown route.
//!
//! Mounted does not mean working. A route that answers 500 passes here.

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

use axum::body::Body;
use http::{Method, Request, StatusCode, header};
use rustryx_api::{Lifecycle, Requires, RouteCatalog, RouteDecl, RouterBuilder};
use rustryx_observability::MetricsHandle;
use serde::Deserialize;
use tower::ServiceExt as _;

use super::tests::offline_config;
use super::{app_state, assemble};

mod run_statuses;
pub(super) mod shape;

/// Every path of the contract starts with it, and only such routes are compared.
const API_PREFIX: &str = "/api/v1/";
const CONTRACT: &str = "docs/openapi/rustryx-api-v1.yaml";
const DEFERRED: &str = "docs/openapi/deferred-operations.yaml";
/// The keys of a path item of the contract that are operations.
const METHODS: [&str; 8] = [
    "get", "put", "post", "delete", "patch", "head", "options", "trace",
];

/// A method on a path. Path parameters are compared by position, not by name: the contract
/// says `{blob_store_name}` where a route says `{name}`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct Operation {
    path: String,
    method: String,
}

impl Operation {
    fn new(method: &str, path: &str) -> Self {
        Self {
            path: rewrite(path, "{}"),
            method: method.to_ascii_uppercase(),
        }
    }
}

/// An operation as the contract names it.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Described {
    id: String,
    path: String,
}

/// `path` with every `{parameter}` replaced by `with`.
fn rewrite(path: &str, with: &str) -> String {
    let mut out = String::with_capacity(path.len());
    let mut inside = false;
    for c in path.chars() {
        match c {
            '{' => {
                inside = true;
                out.push_str(with);
            }
            '}' => inside = false,
            _ if inside => {}
            _ => out.push(c),
        }
    }
    out
}

fn repository_file(relative: &str) -> String {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .join(relative);
    std::fs::read_to_string(&path).unwrap_or_else(|error| panic!("{}: {error}", path.display()))
}

/// The operations of a contract document.
fn described(document: &str) -> Result<BTreeMap<Operation, Described>, String> {
    let spec: serde_yaml_ng::Value =
        serde_yaml_ng::from_str(document).map_err(|error| format!("not YAML: {error}"))?;
    let paths = spec
        .get("paths")
        .and_then(serde_yaml_ng::Value::as_mapping)
        .ok_or("no `paths` mapping")?;
    let mut operations = BTreeMap::new();
    for (path, item) in paths {
        let path = path.as_str().ok_or("a path that is not a string")?;
        if !path.starts_with(API_PREFIX) {
            return Err(format!("{path} is outside {API_PREFIX}"));
        }
        for method in METHODS {
            let Some(operation) = item.get(method) else {
                continue;
            };
            let id = operation
                .get("operationId")
                .and_then(serde_yaml_ng::Value::as_str)
                .ok_or_else(|| format!("{method} {path} has no operationId"))?;
            let described = Described {
                id: id.to_owned(),
                path: path.to_owned(),
            };
            if let Some(other) = operations.insert(Operation::new(method, path), described) {
                return Err(format!(
                    "{method} {path} and {} differ only in parameter names",
                    other.path
                ));
            }
        }
    }
    Ok(operations)
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct DeferredFile {
    deferred: Vec<DeferredGroup>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct DeferredGroup {
    issue: u32,
    operations: Vec<String>,
}

/// The deferred operations: `operationId` to the issue that will mount it.
fn deferred(document: &str) -> Result<BTreeMap<String, u32>, String> {
    let file: DeferredFile =
        serde_yaml_ng::from_str(document).map_err(|error| format!("{DEFERRED}: {error}"))?;
    let mut operations = BTreeMap::new();
    for group in file.deferred {
        if group.issue == 0 {
            return Err(format!("{DEFERRED}: an entry names issue 0"));
        }
        for id in group.operations {
            if let Some(other) = operations.insert(id.clone(), group.issue) {
                return Err(format!(
                    "{DEFERRED}: {id} is listed twice, under #{other} and #{}",
                    group.issue
                ));
            }
        }
    }
    Ok(operations)
}

/// What the node serves under [`API_PREFIX`], read from the router itself.
///
/// A route declared with `Requires::Delegated` carries its path like any other. Only a whole
/// router merged with `RouteSet::delegated` does not: its declaration holds the reason instead,
/// which the prefix leaves out, so a route such a router had under `/api/v1/` would be missed.
async fn served(router: &axum::Router, catalog: &RouteCatalog) -> BTreeSet<Operation> {
    let templates: BTreeSet<&str> = catalog
        .all()
        .map(|route| route.path.as_str())
        .filter(|path| path.starts_with(API_PREFIX))
        .collect();
    let unknown = Method::from_bytes(b"PROBE").expect("an extension method");
    let mut operations = BTreeSet::new();
    for template in templates {
        let request = Request::builder()
            .method(unknown.clone())
            .uri(rewrite(template, "x"))
            .body(Body::empty())
            .expect("request");
        let response = router.clone().oneshot(request).await.expect("response");
        assert_eq!(
            response.status(),
            StatusCode::METHOD_NOT_ALLOWED,
            "{template}: a method no route knows is answered 405"
        );
        let allow = response
            .headers()
            .get(header::ALLOW)
            .and_then(|value| value.to_str().ok())
            .unwrap_or_else(|| panic!("{template}: the 405 carries no Allow header"));
        let methods: Vec<_> = allow
            .split(',')
            .map(str::trim)
            .filter(|method| !method.is_empty())
            .collect();
        assert!(!methods.is_empty(), "{template}: Allow is empty");
        operations.extend(
            methods
                .into_iter()
                .map(|method| Operation::new(method, template)),
        );
    }
    operations
}

/// Every way the contract, the node and the deferred list contradict each other.
fn disagreements(
    contract: &BTreeMap<Operation, Described>,
    served: &BTreeSet<Operation>,
    deferred: &BTreeMap<String, u32>,
) -> Vec<String> {
    let mut found = Vec::new();
    for (operation, described) in contract {
        let Described { id, path } = described;
        let method = &operation.method;
        match (served.contains(operation), deferred.get(id)) {
            (true, None) | (false, Some(_)) => {}
            (false, None) => found.push(format!(
                "{method} {path} ({id}) is in the contract, the node does not serve it and \
                 {DEFERRED} does not defer it to an issue"
            )),
            (true, Some(issue)) => found.push(format!(
                "{id} is deferred to #{issue}, but the node serves {method} {path}: remove it \
                 from {DEFERRED}"
            )),
        }
    }
    for operation in served {
        // axum answers HEAD wherever GET is routed, and OPTIONS belongs to CORS.
        let comes_with_get = operation.method == "HEAD"
            && served.contains(&Operation {
                path: operation.path.clone(),
                method: "GET".to_owned(),
            });
        if comes_with_get || operation.method == "OPTIONS" || contract.contains_key(operation) {
            continue;
        }
        found.push(format!(
            "the node serves {} {}, which {CONTRACT} does not describe",
            operation.method, operation.path
        ));
    }
    for (id, issue) in deferred {
        if !contract.values().any(|described| &described.id == id) {
            found.push(format!(
                "{DEFERRED} defers {id} to #{issue}, but the contract has no such operation"
            ));
        }
    }
    found
}

#[tokio::test]
async fn the_node_serves_every_operation_of_the_contract_or_an_issue_defers_it() {
    let mut config = offline_config();
    // The rate limit would answer 429 before the router does, and the HTTPS rule would answer
    // a plain request before it reaches a route.
    config.limits.rate_limit.enabled = false;
    config.server.require_https = false;
    let metrics = MetricsHandle::new().expect("metrics");
    let components = assemble(&config, &metrics)
        .await
        .expect("assembles without reaching any service");
    let state = app_state(&config, &components, Lifecycle::new(), metrics);
    let mut builder = RouterBuilder::new(state);
    for module in &components.modules {
        builder = builder.module(module.clone());
    }
    let (router, catalog) = builder.build_with_catalog();

    let contract = described(&repository_file(CONTRACT)).expect("the contract");
    let deferred = deferred(&repository_file(DEFERRED)).expect("the deferred list");
    let served = served(&router, &catalog).await;
    assert!(
        served.len() > 50,
        "the node declares its API routes: {served:?}"
    );

    let found = disagreements(&contract, &served, &deferred);
    assert!(
        found.is_empty(),
        "{} disagreement(s) between the contract and the node:\n{}",
        found.len(),
        found.join("\n")
    );
}

fn contract_of(operations: &[(&str, &str, &str)]) -> BTreeMap<Operation, Described> {
    operations
        .iter()
        .map(|(method, path, id)| {
            (
                Operation::new(method, path),
                Described {
                    id: (*id).to_owned(),
                    path: (*path).to_owned(),
                },
            )
        })
        .collect()
}

fn served_of(operations: &[(&str, &str)]) -> BTreeSet<Operation> {
    operations
        .iter()
        .map(|(method, path)| Operation::new(method, path))
        .collect()
}

fn deferred_of(operations: &[(&str, u32)]) -> BTreeMap<String, u32> {
    operations
        .iter()
        .map(|(id, issue)| ((*id).to_owned(), *issue))
        .collect()
}

#[test]
fn a_served_operation_and_a_deferred_one_are_both_in_order() {
    let contract = contract_of(&[
        ("get", "/api/v1/users", "listUsers"),
        ("post", "/api/v1/users", "createUser"),
    ]);
    let served = served_of(&[("GET", "/api/v1/users"), ("HEAD", "/api/v1/users")]);
    let deferred = deferred_of(&[("createUser", 60)]);
    assert_eq!(
        disagreements(&contract, &served, &deferred),
        Vec::<String>::new()
    );
}

#[test]
fn an_operation_that_is_neither_served_nor_deferred_is_reported() {
    let contract = contract_of(&[("delete", "/api/v1/users/{user_id}", "deleteUser")]);
    let found = disagreements(&contract, &BTreeSet::new(), &BTreeMap::new());
    assert_eq!(found.len(), 1, "{found:?}");
    assert!(
        found[0].starts_with("DELETE /api/v1/users/{user_id} (deleteUser) is in the contract"),
        "{found:?}"
    );
}

#[test]
fn a_served_route_the_contract_does_not_describe_is_reported() {
    let contract = contract_of(&[("get", "/api/v1/repositories/{name}/actions/sync", "getSync")]);
    let served = served_of(&[
        ("GET", "/api/v1/repositories/{name}/actions/sync"),
        ("POST", "/api/v1/repositories/{name}/actions/sync"),
    ]);
    let found = disagreements(&contract, &served, &BTreeMap::new());
    assert_eq!(
        found,
        [format!(
            "the node serves POST /api/v1/repositories/{{}}/actions/sync, which {CONTRACT} \
             does not describe"
        )]
    );
}

#[tokio::test]
async fn a_delegated_route_the_contract_does_not_describe_is_reported() {
    let path = "/api/v1/uploads/{name}";
    let router = axum::Router::new().route(path, axum::routing::post(|| async {}));
    let catalog = RouteCatalog {
        api: vec![RouteDecl {
            path: path.to_owned(),
            requires: Requires::Delegated("fixture engine"),
        }],
        // What `RouteSet::delegated` declares: the reason in place of a path.
        artifacts: vec![RouteDecl {
            path: "fixture engine".to_owned(),
            requires: Requires::Delegated("fixture engine"),
        }],
    };
    let served = served(&router, &catalog).await;
    let found = disagreements(&BTreeMap::new(), &served, &BTreeMap::new());
    assert_eq!(
        found,
        [format!(
            "the node serves POST /api/v1/uploads/{{}}, which {CONTRACT} does not describe"
        )]
    );
}

#[test]
fn a_deferred_operation_that_the_node_serves_is_stale() {
    let contract = contract_of(&[("get", "/api/v1/users", "listUsers")]);
    let served = served_of(&[("GET", "/api/v1/users")]);
    let found = disagreements(&contract, &served, &deferred_of(&[("listUsers", 60)]));
    assert_eq!(found.len(), 1, "{found:?}");
    assert!(
        found[0].starts_with("listUsers is deferred to #60, but the node serves GET"),
        "{found:?}"
    );
}

#[test]
fn a_deferred_operation_the_contract_does_not_have_is_reported() {
    let found = disagreements(
        &BTreeMap::new(),
        &BTreeSet::new(),
        &deferred_of(&[("renamedLongAgo", 59)]),
    );
    assert_eq!(found.len(), 1, "{found:?}");
    assert!(
        found[0].contains("defers renamedLongAgo to #59"),
        "{found:?}"
    );
}

#[test]
fn head_without_get_and_any_other_method_count_as_routes() {
    let served = served_of(&[
        ("HEAD", "/api/v1/blobs/{digest}"),
        ("OPTIONS", "/api/v1/me"),
    ]);
    let found = disagreements(&BTreeMap::new(), &served, &BTreeMap::new());
    assert_eq!(found.len(), 1, "{found:?}");
    assert!(found[0].contains("HEAD /api/v1/blobs/{}"), "{found:?}");
}

#[test]
fn path_parameters_are_compared_by_position_not_by_name() {
    assert_eq!(
        Operation::new("get", "/api/v1/blob-stores/{blob_store_name}"),
        Operation::new("GET", "/api/v1/blob-stores/{name}")
    );
    assert_ne!(
        Operation::new("post", "/api/v1/content-selectors/validate"),
        Operation::new("post", "/api/v1/content-selectors/{selector_id}")
    );
    assert_eq!(rewrite("/api/v1/a/{b}/c/{*rest}", "x"), "/api/v1/a/x/c/x");
}

#[test]
fn the_contract_reader_takes_operations_and_refuses_what_it_cannot_compare() {
    let document = "paths:\n  /api/v1/users:\n    parameters: []\n    get: {operationId: listUsers}\n    post: {operationId: createUser}\n";
    let contract = described(document).expect("reads");
    assert_eq!(
        contract.values().map(|d| d.id.as_str()).collect::<Vec<_>>(),
        ["listUsers", "createUser"]
    );
    let nameless = "paths:\n  /api/v1/users:\n    get: {summary: List}\n";
    assert!(described(nameless).unwrap_err().contains("no operationId"));
    let twins = "paths:\n  /api/v1/a/{x}:\n    get: {operationId: one}\n  /api/v1/a/{y}:\n    get: {operationId: two}\n";
    assert!(
        described(twins)
            .unwrap_err()
            .contains("differ only in parameter names")
    );
    let elsewhere = "paths:\n  /service/rest/v1/status:\n    get: {operationId: status}\n";
    assert!(described(elsewhere).unwrap_err().contains("is outside"));
}

#[test]
fn the_deferred_list_needs_an_issue_and_lists_an_operation_once() {
    let list = "deferred:\n- issue: 59\n  operations: [updateRepository, deleteRepository]\n- issue: 60\n  operations: [createUser]\n";
    let deferred_operations = deferred(list).expect("reads");
    assert_eq!(deferred_operations.len(), 3);
    assert_eq!(deferred_operations["createUser"], 60);
    let twice = "deferred:\n- issue: 59\n  operations: [a]\n- issue: 60\n  operations: [a]\n";
    assert!(deferred(twice).unwrap_err().contains("listed twice"));
    let no_issue = "deferred:\n- operations: [a]\n";
    assert!(deferred(no_issue).unwrap_err().contains("issue"));
    let zero = "deferred:\n- issue: 0\n  operations: [a]\n";
    assert!(deferred(zero).unwrap_err().contains("issue 0"));
    let misspelt = "deferred:\n- issue: 59\n  operation: [a]\n";
    assert!(deferred(misspelt).is_err());
}
