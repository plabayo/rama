-- Only the flow ids predating explicit transports can need an alias. The
-- last byte stores transport in its high nibble and IP family in its low one.
WITH active AS (
    SELECT DISTINCT flow_id, CASE WHEN flow_id IS NULL THEN structure_id END AS connection_id
    FROM fp_v2.buckets
    WHERE authorized=$1 AND profile_id=$2 AND day BETWEEN $3 AND $4
)
SELECT false, f.id, CASE WHEN octet_length(f.canonical)::bigint <= $5 THEN f.canonical END
FROM active a JOIN fp_v2.flows f ON f.authorized=$1 AND f.profile_id=$2 AND f.id=a.flow_id
WHERE get_byte(f.canonical,octet_length(f.canonical)-1)<16
UNION ALL
SELECT true, s.id, CASE WHEN octet_length(s.canonical)::bigint <= $5 THEN s.canonical END
FROM active a JOIN fp_v2.structures s ON s.authorized=$1 AND s.id=a.connection_id
