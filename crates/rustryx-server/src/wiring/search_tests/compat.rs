//! What only the compatible routes do: the shape of their errors.

use http::StatusCode;
use serde_json::json;

use super::node::node_with;
use super::{CALLERS, few_files};

#[tokio::test]
async fn too_many_hidden_components_answer_in_the_compat_error_shape() {
    let node = node_with(&CALLERS, few_files()).await;
    // Three files are read and none of them may be browsed, so no component could end a page.
    node.listed(5, |_| false).await;
    for uri in [
        "/service/rest/v1/search",
        "/service/rest/v1/search?repository=first",
        "/service/rest/v1/components?repository=first",
    ] {
        let (status, body) = node.get(uri, Some("not-secret")).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{uri}");
        let message = "Too many components outside your access lie ahead; narrow the search";
        assert_eq!(body, json!({ "message": message }), "{uri}");
    }
}
