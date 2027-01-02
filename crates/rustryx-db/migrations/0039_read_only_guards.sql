-- STO-02: refuse content writes while `system.read_only` is frozen.
-- The check is a statement trigger, so a missed call in application code cannot
-- bypass it. `last_downloaded_at` and download counters do not touch `blob_id`
-- and stay allowed. A missing row means writes are open. A value that does not
-- parse as `ReadOnlyState` counts as frozen, the same rule as
-- `rustryx-api/src/read_only.rs`.

CREATE FUNCTION rx_read_only_frozen() RETURNS boolean
LANGUAGE plpgsql
STABLE
AS $$
DECLARE
    flag jsonb;
BEGIN
    SELECT value INTO flag FROM system_config WHERE key = 'system.read_only';
    IF NOT FOUND THEN
        RETURN false;
    END IF;

    IF jsonb_typeof(flag) IS DISTINCT FROM 'object' THEN
        RETURN true;
    END IF;

    IF EXISTS (
        SELECT 1
          FROM jsonb_object_keys(flag) AS keys(name)
         WHERE keys.name NOT IN ('enabled', 'reason', 'set_by', 'set_at')
    ) THEN
        RETURN true;
    END IF;

    IF flag ? 'enabled' AND jsonb_typeof(flag -> 'enabled') IS DISTINCT FROM 'boolean' THEN
        RETURN true;
    END IF;
    IF flag ? 'reason' AND jsonb_typeof(flag -> 'reason') IS DISTINCT FROM 'string' THEN
        RETURN true;
    END IF;
    IF flag ? 'set_by' THEN
        IF jsonb_typeof(flag -> 'set_by') = 'null' THEN
            NULL;
        ELSIF jsonb_typeof(flag -> 'set_by') IS DISTINCT FROM 'string'
           OR (flag ->> 'set_by') !~* '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$' THEN
            RETURN true;
        END IF;
    END IF;
    IF flag ? 'set_at' THEN
        IF jsonb_typeof(flag -> 'set_at') = 'null' THEN
            NULL;
        ELSIF jsonb_typeof(flag -> 'set_at') IS DISTINCT FROM 'string' THEN
            RETURN true;
        ELSIF (flag ->> 'set_at') !~
              '^[0-9]{4}-[0-9]{2}-[0-9]{2}T([01][0-9]|2[0-3]):[0-5][0-9]:[0-5][0-9](\.[0-9]+)?(Z|[+-]([01][0-9]|2[0-3]):[0-5][0-9])$' THEN
            -- PostgreSQL accepts date-only text, hour 24 and second 60, which
            -- `ReadOnlyState` rejects. A value the API treats as unreadable must
            -- freeze writes here too.
            RETURN true;
        ELSE
            BEGIN
                PERFORM (flag ->> 'set_at')::timestamptz;
            EXCEPTION WHEN others THEN
                RETURN true;
            END;
        END IF;
    END IF;

    RETURN COALESCE((flag ->> 'enabled')::boolean, false);
END
$$;

CREATE FUNCTION rx_assert_writable() RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
    IF rx_read_only_frozen() THEN
        RAISE EXCEPTION 'read only mode'
            USING ERRCODE = 'RX007';
    END IF;
    RETURN NULL;
END
$$;

CREATE TRIGGER assets_readonly
    BEFORE INSERT OR DELETE OR UPDATE OF blob_id ON assets
    FOR EACH STATEMENT EXECUTE FUNCTION rx_assert_writable();

CREATE TRIGGER components_readonly
    BEFORE INSERT OR DELETE ON components
    FOR EACH STATEMENT EXECUTE FUNCTION rx_assert_writable();
