//! The authorizer of a node.
//!
//! One function builds it, so the node and the tests that prove its boundaries use the same
//! construction. The project access port is a required argument: a node cannot be built
//! without project memberships, which would silently drop every project role (design 3.e
//! rule 6, REG-10).

use std::sync::Arc;

use rustryx_core::ports::{ProjectAccessRepo, RoleRepo, SelectorRepo};
use rustryx_rbac::{Rbac, RbacConfig, RbacStores};

/// The stores the authorizer reads.
pub(crate) struct AuthorizerStores {
    pub(crate) roles: Arc<dyn RoleRepo>,
    pub(crate) selectors: Arc<dyn SelectorRepo>,
    pub(crate) projects: Arc<dyn ProjectAccessRepo>,
}

/// Builds the authorizer over roles, selectors and project memberships, with the global
/// anonymous switch at `anonymous_enabled`.
pub(crate) fn authorizer(stores: AuthorizerStores, anonymous_enabled: bool) -> Rbac {
    Rbac::from_stores(
        RbacStores {
            roles: stores.roles,
            selectors: stores.selectors,
            projects: Some(stores.projects),
        },
        &RbacConfig {
            anonymous_enabled,
            ..RbacConfig::default()
        },
    )
}
