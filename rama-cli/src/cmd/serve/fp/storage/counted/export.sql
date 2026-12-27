-- Collapse retained days before comparing revisions. A request flow owns
-- all its shapes and components. Connection observations have no flow, so
-- use their capability group, component domain and connection context.
-- The latter precedes the framed 32-byte structure id and optional u16 revision.
WITH scopes AS (
    SELECT b.scope, b.scope_canonical, b.domain, b.structure_id, b.flow_id,
           array_agg(b.day ORDER BY b.day) AS days, sum(b.total) AS volume,
           CASE WHEN substring(b.scope_canonical FROM octet_length(b.scope_canonical)-41 FOR 8)
                     = '\x0000000000000020'::bytea
                THEN get_byte(b.scope_canonical,octet_length(b.scope_canonical)-2)*256
                   + get_byte(b.scope_canonical,octet_length(b.scope_canonical)-1)
                ELSE 0 END AS revision
    FROM fp_v2.buckets b
    WHERE b.authorized=$1 AND b.profile_id=$2 AND b.day BETWEEN $3 AND $4
    GROUP BY b.scope,b.scope_canonical,b.domain,b.structure_id,b.flow_id
), keyed AS (
    SELECT s.*, coalesce(a.normalized, s.flow_id, s.structure_id) AS group_id,
           CASE WHEN s.flow_id IS NULL THEN s.domain END AS connection_domain,
           CASE WHEN s.flow_id IS NULL THEN
               substring(s.scope_canonical FOR octet_length(s.scope_canonical)
                         - 40 - CASE WHEN s.revision=0 THEN 0 ELSE 2 END)
           END AS connection_key
    FROM scopes s
    LEFT JOIN unnest($7::bytea[], $8::bytea[]) AS a(stored,normalized) ON a.stored=coalesce(s.flow_id,s.structure_id)
), revisions AS (
    SELECT k.*, max(revision) OVER (PARTITION BY group_id,connection_domain,connection_key) AS newest
    FROM keyed k
), eligible AS (
    SELECT r.*, (SELECT count(DISTINCT x.run) FROM fp_v2.samples x
                 WHERE x.authorized=$1 AND x.scope=r.scope AND x.day BETWEEN $3 AND $4) AS runs
    FROM revisions r WHERE revision=newest
), ranked AS (
    SELECT e.*, row_number() OVER (PARTITION BY group_id,connection_key,domain
            ORDER BY runs DESC, cardinality(days) DESC, volume DESC, scope) AS layer_rank
    FROM eligible e
), selected AS (
    SELECT r.*, count(*) OVER () AS retained
    FROM ranked r
    ORDER BY (layer_rank=1) DESC, runs DESC, cardinality(days) DESC, volume DESC, scope
    LIMIT $6
)
SELECT b.scope,
       CASE WHEN octet_length(b.scope_canonical)::bigint <= $5 THEN b.scope_canonical END,
       b.domain,b.structure_id,
       CASE WHEN octet_length(s.canonical)::bigint <= $5 THEN s.canonical END,
       b.flow_id, CASE WHEN octet_length(f.canonical)::bigint <= $5 THEN f.canonical END,
       b.days, b.newest, b.retained, (SELECT count(*) FROM revisions WHERE revision<>newest)
FROM selected b
JOIN fp_v2.structures s ON s.authorized=$1 AND s.id=b.structure_id
LEFT JOIN fp_v2.flows f ON f.authorized=$1 AND f.profile_id=$2 AND f.id=b.flow_id
ORDER BY (b.layer_rank=1) DESC, b.runs DESC, cardinality(b.days) DESC, b.volume DESC, b.scope
