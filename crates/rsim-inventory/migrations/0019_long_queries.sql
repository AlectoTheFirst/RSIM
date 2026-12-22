-- Long query arguments in insertion order. Each text starts at the end
-- of its predecessor, so pruning by byte budget needs only an index range.
CREATE TABLE long_queries (
    qid text PRIMARY KEY CHECK (qid ~ '^h[0-9a-f]{32}$'),
    body text NOT NULL CHECK (octet_length(body) > 0),
    start_byte bigint NOT NULL UNIQUE CHECK (start_byte >= 0)
);
