-- Nested conditional keysets. A nested keyset keeps one row in
-- conditional_keyset: depth is the number of its components,
-- outcome_collection_id is the nested collection ID, and condition_id and
-- outcome_collection hold its first component. Its components, in ascending
-- condition ID order, are in conditional_keyset_component. A root keyset has
-- depth 1 and no component rows. Additive only: existing rows stay valid.
ALTER TABLE conditional_keyset ADD COLUMN depth INTEGER NOT NULL DEFAULT 1;

CREATE TABLE conditional_keyset_component (
    keyset_id              TEXT    NOT NULL,
    ordinal                INTEGER NOT NULL,
    condition_id           TEXT    NOT NULL,
    outcome_collection     TEXT    NOT NULL,
    outcome_collection_id  TEXT    NOT NULL,
    PRIMARY KEY (keyset_id, ordinal),
    UNIQUE (keyset_id, condition_id),
    FOREIGN KEY (keyset_id) REFERENCES conditional_keyset(id),
    FOREIGN KEY (condition_id) REFERENCES conditions(condition_id)
);

CREATE INDEX conditional_keyset_component_condition_id_idx
    ON conditional_keyset_component(condition_id);
