-- Store each amount and fee in the unit of its route as BIGINT.
--
-- INTEGER holds at most 2^31 - 1. In msat that is about 2,147,483 sat. An msat
-- on-chain route goes above it: its maximum is 5,000,000 sat (5 * 10^9 msat),
-- and a proof of 2^32 msat is a normal denomination of such an amount.
--
-- Each existing value keeps its meaning: INTEGER to BIGINT is exact. No view,
-- generated column, CHECK constraint or index uses these columns.
--
-- ALTER COLUMN TYPE rewrites each table and its indexes. It holds an ACCESS
-- EXCLUSIVE lock on each table until the migration transaction commits.
-- Timestamps, indexes and small counters stay INTEGER.
ALTER TABLE mint_quote
    ALTER COLUMN amount TYPE BIGINT,
    ALTER COLUMN amount_paid TYPE BIGINT,
    ALTER COLUMN amount_issued TYPE BIGINT;

ALTER TABLE mint_quote_payments
    ALTER COLUMN amount TYPE BIGINT;

ALTER TABLE mint_quote_issued
    ALTER COLUMN amount TYPE BIGINT;

ALTER TABLE melt_quote
    ALTER COLUMN amount TYPE BIGINT,
    ALTER COLUMN fee_reserve TYPE BIGINT;

ALTER TABLE melt_request
    ALTER COLUMN inputs_amount TYPE BIGINT,
    ALTER COLUMN inputs_fee TYPE BIGINT;

ALTER TABLE proof
    ALTER COLUMN amount TYPE BIGINT;

ALTER TABLE blind_signature
    ALTER COLUMN amount TYPE BIGINT;
