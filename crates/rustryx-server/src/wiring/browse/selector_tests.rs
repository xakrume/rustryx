//! A content selector grants a part of a repository: the tree and the component routes judge
//! every file by its own path.

mod components;
mod node;
mod tree;

use node::{Account, Grant, NOT_SECRET, PUBLIC};

/// One account for each kind of caller of `first`.
const CALLERS: [Account; 4] = [
    ("not-secret", &[Grant::Part("first", NOT_SECRET)]),
    ("public-only", &[Grant::Part("first", PUBLIC)]),
    ("whole", &[Grant::Whole("first")]),
    ("nobody", &[]),
];
