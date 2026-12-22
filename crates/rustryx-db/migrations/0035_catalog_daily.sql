-- One row per UTC day: the highest catalog size observed that day.
-- The status page records today and reads the 30-day peak. There is no hard cap.

CREATE TABLE catalog_daily (
    day        date PRIMARY KEY,
    components bigint NOT NULL CHECK (components >= 0)
);
