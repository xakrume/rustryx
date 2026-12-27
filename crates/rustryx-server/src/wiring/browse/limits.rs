//! How far one browse request reads.

use crate::wiring::assets::ScanBudget;
use crate::wiring::component_listing::ComponentBudget;

/// How far one request reads.
#[derive(Debug, Clone, Copy)]
pub(super) struct Limits {
    /// Files of one repository a folder is made of.
    pub(super) tree_files: usize,
    /// Reads of one repository while the tree passes over files a narrower grant leaves out.
    pub(super) tree: ScanBudget,
    /// Reads of the component list, `ComponentBudget::list`.
    pub(super) components: ScanBudget,
    /// Files read for the components of one list request, `ComponentBudget::files`.
    pub(super) component_files: usize,
}

impl Default for Limits {
    fn default() -> Self {
        let components = ComponentBudget::default();
        Self {
            tree_files: 2_000,
            tree: ScanBudget::default(),
            components: components.list,
            component_files: components.files,
        }
    }
}
