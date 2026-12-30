//! The version of a repository row, and the checked create, update and delete.

use rustryx_core::error::PolicyViolation;
use rustryx_core::ids::RepositoryId;
use rustryx_core::model::Repository;
use rustryx_core::repository_edit::{
    DeletedRepository, GroupNode, RepositoryDelete, RepositoryDeleteError, RepositoryEditError,
    check_members,
};
use time::OffsetDateTime;

use super::state::State;

/// The row as the database compares it: the project is a reference, its name and visibility are
/// joined in, and neither the version nor the time of the last write is a change by itself.
fn row(repository: &Repository) -> serde_json::Value {
    let mut row = serde_json::to_value(repository).unwrap_or_default();
    row["project"] = row["project"]["id"].clone();
    row["version"] = serde_json::Value::Null;
    row["updated_at"] = serde_json::Value::Null;
    row
}

impl State {
    /// Every write of a repository row goes through here: the version moves when the row changed
    /// and only then, like the trigger `repositories_version_bump` does it.
    pub(crate) fn write_repository(&mut self, mut next: Repository) -> Repository {
        next.version = match self.repositories.get(&next.id) {
            None => 1,
            Some(stored) if row(stored) == row(&next) => stored.version,
            Some(stored) => stored.version.saturating_add(1),
        };
        self.repositories.insert(next.id, next.clone());
        next
    }

    /// Applies `edit` to every stored repository it wants to change.
    pub(crate) fn edit_repositories(&mut self, edit: impl Fn(&mut Repository)) {
        let rows: Vec<Repository> = self.repositories.values().cloned().collect();
        for mut repository in rows {
            edit(&mut repository);
            self.write_repository(repository);
        }
    }

    fn check_group(&self, repository: &Repository) -> Result<(), RepositoryEditError> {
        let all: Vec<GroupNode> = self.repositories.values().map(GroupNode::from).collect();
        Ok(check_members(&GroupNode::from(repository), &all)?)
    }

    pub(crate) fn create_checked(
        &mut self,
        repository: &Repository,
    ) -> Result<Repository, RepositoryEditError> {
        let taken = self
            .repositories
            .values()
            .any(|r| r.id == repository.id || r.name == repository.name);
        if taken {
            return Err(RepositoryEditError::NameTaken);
        }
        self.check_references(repository)?;
        self.check_group(repository)?;
        let mut stored = repository.clone();
        self.sync_project(&mut stored)?;
        Ok(self.write_repository(stored))
    }

    pub(crate) fn update_checked(
        &mut self,
        repository: &Repository,
        expected_version: i64,
    ) -> Result<Repository, RepositoryEditError> {
        let Some(stored) = self.repositories.get(&repository.id).cloned() else {
            return Err(RepositoryEditError::Missing);
        };
        if stored.version != expected_version {
            return Err(RepositoryEditError::Stale);
        }
        if stored.name != repository.name
            || stored.format != repository.format
            || stored.repo_type != repository.repo_type
            || stored.blob_store_id != repository.blob_store_id
        {
            return Err(RepositoryEditError::Identity);
        }
        self.check_references(repository)?;
        let members = |of: &Repository| of.group.as_ref().map(|group| group.members.clone());
        if members(&stored) != members(repository) {
            self.check_group(repository)?;
        }
        let mut next = repository.clone();
        next.created_at = stored.created_at;
        next.project = stored.project;
        self.sync_project(&mut next)?;
        Ok(self.write_repository(next))
    }

    /// The foreign key of the routing rule. The double takes any blob store id, as it always did.
    fn check_references(&self, repository: &Repository) -> Result<(), RepositoryEditError> {
        match repository.routing_rule_id {
            Some(rule) if !self.routing_rules.contains_key(&rule) => {
                Err(RepositoryEditError::UnknownReference)
            }
            _ => Ok(()),
        }
    }

    pub(crate) fn delete_checked(
        &mut self,
        id: RepositoryId,
        request: &RepositoryDelete,
        now: OffsetDateTime,
    ) -> Result<DeletedRepository, RepositoryDeleteError> {
        let Some(repository) = self.repositories.get(&id).cloned() else {
            return Err(RepositoryDeleteError::Missing);
        };
        if request
            .expected_version
            .is_some_and(|expected| expected != repository.version)
        {
            return Err(RepositoryDeleteError::Stale);
        }
        let component_count = self.deletable_content(&repository, request.include_content)?;
        if self.is_promoted(id) {
            return Err(RepositoryDeleteError::Referenced);
        }
        if let Some(hold) = self.legal_hold(&repository, None, now) {
            return Err(PolicyViolation::Held { hold }.into());
        }
        self.guard_repository_delete(&repository, now)?;
        self.repositories.remove(&id);
        self.remove_repository_rows(id);
        Ok(DeletedRepository { component_count })
    }

    /// Refuses a member of a group, and content the caller did not ask to delete. Returns the
    /// number of components.
    fn deletable_content(
        &self,
        repository: &Repository,
        include_content: bool,
    ) -> Result<u64, RepositoryDeleteError> {
        let mut groups: Vec<_> = self
            .repositories
            .values()
            .filter(|other| {
                other
                    .group
                    .iter()
                    .any(|group| group.members.contains(&repository.name))
            })
            .map(|group| (group.id, group.name.clone()))
            .collect();
        if !groups.is_empty() {
            groups.sort_by(|a, b| a.1.cmp(&b.1));
            return Err(RepositoryDeleteError::HeldByGroups(groups));
        }
        let components = self
            .components
            .values()
            .filter(|component| component.repository_id == repository.id)
            .count();
        let component_count = u64::try_from(components).unwrap_or(u64::MAX);
        // What a proxy keeps can be fetched again, an upload cannot.
        let uploads = repository.repo_type == rustryx_core::model::RepoType::Hosted
            && self
                .assets
                .values()
                .any(|asset| asset.repository_id == repository.id);
        if !include_content && (component_count > 0 || uploads) {
            return Err(RepositoryDeleteError::NotEmpty { component_count });
        }
        Ok(component_count)
    }

    /// The foreign keys of the promotion tables, which are `ON DELETE RESTRICT`.
    fn is_promoted(&self, id: RepositoryId) -> bool {
        let named = self.promotions.iter().any(|(_, request)| {
            request.source_repository_id == id || request.target_repository_id == id
        });
        named
            || self.promotion_items.values().flatten().any(|item| {
                self.components
                    .get(&item.component_id)
                    .is_some_and(|component| component.repository_id == id)
            })
    }
}
