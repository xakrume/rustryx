//! How far one browse request reads.

use crate::wiring::assets::ScanBudget;

/// How far one request reads.
#[derive(Debug, Clone, Copy)]
pub(super) struct Limits {
    /// Files of one repository a folder is made of.
    pub(super) tree_files: usize,
    /// Reads of one repository while the tree passes over files a narrower grant leaves out.
    pub(super) tree: ScanBudget,
    /// Reads of the component list while it passes over components a narrower grant leaves
    /// out. The rows are fewer than for files: the files of every component are read too.
    pub(super) components: ScanBudget,
    /// Files read for the components of one list request while a narrower grant is applied,
    /// at least one for every component. One component can hold many files, so the reads of
    /// the list alone do not bound the request.
    pub(super) component_files: usize,
}

impl Default for Limits {
    fn default() -> Self {
        let files = ScanBudget::default();
        Self {
            tree_files: 2_000,
            tree: files,
            components: ScanBudget {
                scan_rows: 100,
                ..files
            },
            component_files: 10_000,
        }
    }
}
