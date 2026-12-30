-- Optimistic concurrency of repository edits. A trigger moves the version and not the statements:
-- a repository row has many writers (edits, projects, quotas, registries, blob store groups,
-- cleanup policies), and a release that does not know the column writes too.

ALTER TABLE repositories ADD COLUMN version bigint NOT NULL DEFAULT 1;

-- A version supplied by a writer is ignored. `updated_at` alone is not a change: some writers
-- stamp it with every statement.
CREATE FUNCTION repositories_version_bump() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE
    written_at timestamptz := NEW.updated_at;
BEGIN
    NEW.version := OLD.version;
    NEW.updated_at := OLD.updated_at;
    IF NEW IS DISTINCT FROM OLD THEN
        NEW.version := OLD.version + 1;
    END IF;
    NEW.updated_at := written_at;
    RETURN NEW;
END $$;

-- BEFORE triggers of one event fire in the order of their names. This one has to come after
-- `repositories_project_sync`, which can still change `allow_anonymous`.
CREATE TRIGGER repositories_version_bump BEFORE UPDATE ON repositories
    FOR EACH ROW EXECUTE FUNCTION repositories_version_bump();
