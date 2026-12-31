-- Deleting an account sets `created_by` to NULL in both tables (ON DELETE SET NULL). Without an
-- index each delete reads them from end to end, and in a large store it runs into the statement
-- timeout. Partial: most rows of a proxy have no uploader, and the foreign key never looks for one
-- of those.
--
-- Plain and not CONCURRENTLY: every other migration is one transaction, and a concurrent build
-- that fails leaves an invalid index and a half applied migration for an operator to repair. The
-- price is that uploads wait until both indexes are built: the locks are held to the commit.

CREATE INDEX ix_components_created_by ON components (created_by) WHERE created_by IS NOT NULL;
CREATE INDEX ix_assets_created_by ON assets (created_by) WHERE created_by IS NOT NULL;
