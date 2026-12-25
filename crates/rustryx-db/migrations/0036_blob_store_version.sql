-- Optimistic concurrency of blob store edits: an UPDATE names the version it read and moves it,
-- so the second of two edits made from one state is refused. The API builds the ETag from it.
-- A binary that does not know the column inserts at 1 and edits without moving the version.

ALTER TABLE blob_stores ADD COLUMN version bigint NOT NULL DEFAULT 1;
