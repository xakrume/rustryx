//! Rules and outcomes of a repository edit: what makes a list of group members acceptable, and
//! why a store refused to create, change or delete a repository.
//!
//! The rules live here and not in a handler because they hold for the graph of all groups. Only
//! the store can judge it while no other group changes, and every store must judge it alike.

use std::collections::{HashMap, HashSet};

use crate::error::{MutationError, PolicyViolation, StoreError};
use crate::ids::RepositoryId;
use crate::model::{RepoFormat, Repository};
use crate::names::RepoName;

/// How many groups may enclose each other, the outermost included. The engine stops resolving
/// a request at this depth, so a deeper group would answer with an error instead of content.
pub const MAX_GROUP_DEPTH: usize = 4;

/// What the membership rules need to know about a repository.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GroupNode {
    /// Its name, which is how groups refer to it.
    pub name: RepoName,
    /// Its format.
    pub format: RepoFormat,
    /// The members of a group; `None` for a hosted or proxy repository.
    pub members: Option<Vec<RepoName>>,
}

impl From<&Repository> for GroupNode {
    fn from(repository: &Repository) -> Self {
        Self {
            name: repository.name.clone(),
            format: repository.format,
            members: repository.group.as_ref().map(|group| group.members.clone()),
        }
    }
}

/// Why one member of a list cannot be in it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum MemberFault {
    /// No repository has this name.
    Unknown,
    /// The repository has another format than the group.
    OtherFormat,
    /// It is the group itself.
    Itself,
}

/// Why a list of members was refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum MembershipError {
    /// These entries, by position in the list, are wrong on their own.
    #[error("group members are not valid")]
    Members(Vec<(usize, MemberFault)>),
    /// These members contain the group already, directly or through other groups.
    #[error("the group would contain itself")]
    Cycle(Vec<RepoName>),
    /// More than [`MAX_GROUP_DEPTH`] groups would enclose each other.
    #[error("groups would nest too deep")]
    TooDeep,
}

/// Judges the members of `edited` against `all` repositories. A stored state of `edited` in `all`
/// is ignored.
///
/// # Errors
/// [`MembershipError`], the faults of single members before those of the graph.
pub fn check_members(edited: &GroupNode, all: &[GroupNode]) -> Result<(), MembershipError> {
    let Some(members) = &edited.members else {
        return Ok(());
    };
    let known: HashMap<&RepoName, &GroupNode> = all
        .iter()
        .filter(|node| node.name != edited.name)
        .chain(std::iter::once(edited))
        .map(|node| (&node.name, node))
        .collect();
    let faults: Vec<(usize, MemberFault)> = members
        .iter()
        .enumerate()
        .filter_map(|(index, member)| fault(edited, member, &known).map(|fault| (index, fault)))
        .collect();
    if !faults.is_empty() {
        return Err(MembershipError::Members(faults));
    }
    let back: Vec<RepoName> = members
        .iter()
        .filter(|member| reaches(member, &edited.name, &known))
        .cloned()
        .collect();
    if !back.is_empty() {
        return Err(MembershipError::Cycle(back));
    }
    // The edited group is counted in both directions.
    if groups_below(&edited.name, &known) + groups_above(&edited.name, &known) - 1 > MAX_GROUP_DEPTH
    {
        return Err(MembershipError::TooDeep);
    }
    Ok(())
}

type Known<'a> = HashMap<&'a RepoName, &'a GroupNode>;

fn fault(edited: &GroupNode, member: &RepoName, known: &Known<'_>) -> Option<MemberFault> {
    if *member == edited.name {
        return Some(MemberFault::Itself);
    }
    match known.get(member) {
        None => Some(MemberFault::Unknown),
        Some(node) if node.format != edited.format => Some(MemberFault::OtherFormat),
        Some(_) => None,
    }
}

fn members_of<'a>(name: &RepoName, known: &Known<'a>) -> &'a [RepoName] {
    known
        .get(name)
        .and_then(|node| node.members.as_deref())
        .unwrap_or_default()
}

fn reaches(start: &RepoName, target: &RepoName, known: &Known<'_>) -> bool {
    let mut seen = HashSet::from([start.clone()]);
    let mut open = vec![start.clone()];
    while let Some(name) = open.pop() {
        if name == *target {
            return true;
        }
        for member in members_of(&name, known) {
            if seen.insert(member.clone()) {
                open.push(member.clone());
            }
        }
    }
    false
}

/// Length of the longest chain of groups that starts at `name` and goes down.
fn groups_below(name: &RepoName, known: &Known<'_>) -> usize {
    longest(name, |level| {
        level
            .iter()
            .flat_map(|group| members_of(group, known))
            .filter(|member| known.get(member).is_some_and(|node| node.members.is_some()))
            .cloned()
            .collect()
    })
}

/// Length of the longest chain of groups that ends at `name`.
fn groups_above(name: &RepoName, known: &Known<'_>) -> usize {
    longest(name, |level| {
        known
            .values()
            .filter(|node| {
                node.members
                    .iter()
                    .flatten()
                    .any(|member| level.contains(member))
            })
            .map(|node| node.name.clone())
            .collect()
    })
}

/// Walks level by level, so a graph with many paths costs no more than its edges per level. Stops
/// once the answer is too deep: a cycle among other groups, left by an older release, has no end.
fn longest(start: &RepoName, next: impl Fn(&HashSet<RepoName>) -> HashSet<RepoName>) -> usize {
    let mut level = HashSet::from([start.clone()]);
    let mut length = 0;
    while !level.is_empty() && length <= MAX_GROUP_DEPTH {
        length += 1;
        level = next(&level);
    }
    length
}

/// Why a repository was not created or changed. Nothing was written.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum RepositoryEditError {
    /// The repository does not exist (any more).
    #[error("repository not found")]
    Missing,
    /// The row has another version than the caller read.
    #[error("the repository was changed by someone else")]
    Stale,
    /// Another repository has the name.
    #[error("repository name already exists")]
    NameTaken,
    /// Name, format, type or blob store differ from the stored row.
    #[error("name, format, type and blob store of a repository cannot change")]
    Identity,
    /// The members of the group are not acceptable.
    #[error(transparent)]
    Membership(#[from] MembershipError),
    /// The routing rule or the blob store does not exist (any more).
    #[error("the repository refers to an object that does not exist")]
    UnknownReference,
    /// The store failed.
    #[error(transparent)]
    Store(#[from] StoreError),
}

/// What the caller of a deletion asked for.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RepositoryDelete {
    /// Delete only this version.
    pub expected_version: Option<i64>,
    /// Delete the content too. Without it a repository that holds some stays.
    pub include_content: bool,
}

/// What a deletion took along.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DeletedRepository {
    /// Components.
    pub component_count: u64,
}

/// Why a repository was not deleted. Nothing was deleted.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum RepositoryDeleteError {
    /// The repository does not exist (any more).
    #[error("repository not found")]
    Missing,
    /// The row has another version than the caller read.
    #[error("the repository was changed by someone else")]
    Stale,
    /// These groups, ordered by name, have it as a member.
    #[error("the repository is a member of a group")]
    HeldByGroups(Vec<(RepositoryId, RepoName)>),
    /// It holds content and the caller did not ask to delete that. Files a client uploaded
    /// without a component count as content too, so the count can be zero.
    #[error("the repository is not empty")]
    NotEmpty {
        /// Components.
        component_count: u64,
    },
    /// A record that is kept names the repository or one of its components. Today that is a
    /// promotion request, whoever is its source or its target.
    #[error("another record refers to the repository")]
    Referenced,
    /// An immutability rule, a hold or the read only mode forbids it.
    #[error(transparent)]
    Violation(#[from] PolicyViolation),
    /// The store failed.
    #[error(transparent)]
    Store(#[from] StoreError),
}

impl From<MutationError> for RepositoryDeleteError {
    fn from(error: MutationError) -> Self {
        match error {
            MutationError::Violation(violation) => Self::Violation(violation),
            MutationError::Store(store) => Self::Store(store),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn name(raw: &str) -> RepoName {
        RepoName::parse(raw).expect("name")
    }

    fn group(raw: &str, members: &[&str]) -> GroupNode {
        GroupNode {
            name: name(raw),
            format: RepoFormat::Raw,
            members: Some(members.iter().map(|member| name(member)).collect()),
        }
    }

    fn hosted(raw: &str, format: RepoFormat) -> GroupNode {
        GroupNode {
            name: name(raw),
            format,
            members: None,
        }
    }

    /// `g1` holds `g2` and so on down to a hosted repository: `length` groups.
    fn chain(length: usize) -> Vec<GroupNode> {
        let mut all = vec![hosted("files", RepoFormat::Raw)];
        for index in 1..=length {
            let member = if index == length {
                "files".to_owned()
            } else {
                format!("g{}", index + 1)
            };
            all.push(group(&format!("g{index}"), &[&member]));
        }
        all
    }

    #[test]
    fn a_member_must_exist_have_the_format_and_be_another_repository() {
        let all = [
            hosted("files", RepoFormat::Raw),
            hosted("jars", RepoFormat::Maven2),
        ];
        let edited = group("all", &["files", "jars", "nope", "all"]);
        assert_eq!(
            check_members(&edited, &all),
            Err(MembershipError::Members(vec![
                (1, MemberFault::OtherFormat),
                (2, MemberFault::Unknown),
                (3, MemberFault::Itself),
            ]))
        );
        assert_eq!(check_members(&group("all", &["files"]), &all), Ok(()));
        assert_eq!(check_members(&all[0], &all), Ok(()), "not a group");
    }

    #[test]
    fn must_not_let_a_group_reach_itself_through_others() {
        let mut all = chain(3);
        all.push(hosted("other", RepoFormat::Raw));
        let edited = group("g3", &["other", "g1", "g2"]);
        assert_eq!(
            check_members(&edited, &all),
            Err(MembershipError::Cycle(vec![name("g1"), name("g2")]))
        );
    }

    #[test]
    fn as_many_groups_nest_as_the_engine_resolves() {
        let all = chain(MAX_GROUP_DEPTH - 1);
        assert_eq!(check_members(&group("top", &["g1"]), &all), Ok(()));
        let all = chain(MAX_GROUP_DEPTH);
        assert_eq!(
            check_members(&group("top", &["g1"]), &all),
            Err(MembershipError::TooDeep)
        );
    }

    /// The edited group can be the bottom of one chain and the top of another.
    #[test]
    fn the_groups_above_the_edited_one_count_too() {
        let mut all = vec![
            hosted("files", RepoFormat::Raw),
            group("a1", &["a2"]),
            group("a2", &["mid"]),
            group("mid", &["files"]),
            group("b1", &["files"]),
            group("b2", &["b1"]),
        ];
        assert_eq!(check_members(&group("mid", &["b1"]), &all), Ok(()));
        assert_eq!(
            check_members(&group("mid", &["b2"]), &all),
            Err(MembershipError::TooDeep)
        );
        // The deepest of several paths counts.
        all.push(group("a0", &["files", "a1"]));
        assert_eq!(
            check_members(&group("mid", &["files", "b1"]), &all),
            Err(MembershipError::TooDeep)
        );
    }

    #[test]
    fn a_cycle_among_other_groups_does_not_hang_the_check() {
        let all = [
            hosted("files", RepoFormat::Raw),
            group("x", &["y"]),
            group("y", &["x"]),
        ];
        assert_eq!(
            check_members(&group("top", &["x"]), &all),
            Err(MembershipError::TooDeep)
        );
        assert_eq!(check_members(&group("top", &["files"]), &all), Ok(()));
    }
}
