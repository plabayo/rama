-- The legacy row format is retired: its evidence, runs and bookkeeping go, and the
-- quotas are recounted from what remains. A one-off pass may outlast the usual bound.
SET LOCAL statement_timeout = '10min';
DELETE FROM fp_v2.buckets WHERE domain IN (22, 23, 24);
DELETE FROM fp_v2.runs WHERE legacy;
DROP TABLE fp_v2.legacy_rejections;
DROP FUNCTION fp_v2.count_legacy_rejection();
DROP TABLE fp_v2.legacy_imports;
ALTER TABLE fp_v2.runs DROP COLUMN legacy;
ALTER TABLE fp_v2.quotas DROP COLUMN legacy_runs, DROP COLUMN legacy_rejections;
DELETE FROM fp_v2.values v WHERE
    NOT EXISTS (SELECT 1 FROM fp_v2.literal_counts c WHERE c.authorized=v.authorized AND c.value_id=v.id)
    AND NOT EXISTS (SELECT 1 FROM fp_v2.samples s WHERE s.authorized=v.authorized AND s.value_id=v.id);
DELETE FROM fp_v2.structures s WHERE
    NOT EXISTS (SELECT 1 FROM fp_v2.buckets b WHERE b.authorized=s.authorized AND b.structure_id=s.id);
DELETE FROM fp_v2.flows f WHERE
    NOT EXISTS (SELECT 1 FROM fp_v2.buckets b
        WHERE b.authorized=f.authorized AND b.profile_id=f.profile_id AND b.flow_id=f.id);
DELETE FROM fp_v2.profiles p WHERE
    NOT EXISTS (SELECT 1 FROM fp_v2.buckets b WHERE b.authorized=p.authorized AND b.profile_id=p.id)
    AND NOT EXISTS (SELECT 1 FROM fp_v2.flows f WHERE f.authorized=p.authorized AND f.profile_id=p.id);
UPDATE fp_v2.quotas q SET
    profiles = (SELECT count(*) FROM fp_v2.profiles p WHERE p.authorized=q.authorized),
    flows = (SELECT count(*) FROM fp_v2.flows f WHERE f.authorized=q.authorized),
    structures = (SELECT count(*) FROM fp_v2.structures s WHERE s.authorized=q.authorized),
    buckets = (SELECT count(*) FROM fp_v2.buckets b WHERE b.authorized=q.authorized),
    runs = (SELECT count(*) FROM fp_v2.runs r WHERE r.authorized=q.authorized),
    interned_values = (SELECT count(*) FROM fp_v2.values v WHERE v.authorized=q.authorized),
    canonical_bytes =
        (SELECT coalesce(sum(octet_length(p.canonical)), 0) FROM fp_v2.profiles p WHERE p.authorized=q.authorized)
        + (SELECT coalesce(sum(octet_length(f.canonical)), 0) FROM fp_v2.flows f WHERE f.authorized=q.authorized)
        + (SELECT coalesce(sum(octet_length(s.canonical)), 0) FROM fp_v2.structures s WHERE s.authorized=q.authorized)
        + (SELECT coalesce(sum(octet_length(b.scope_canonical)), 0) FROM fp_v2.buckets b WHERE b.authorized=q.authorized)
        + (SELECT coalesce(sum(octet_length(v.canonical)), 0) FROM fp_v2.values v WHERE v.authorized=q.authorized);
