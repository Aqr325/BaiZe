-- Content-addressed evidence hash on findings (Suijin-style tamper-evident proofs).
-- BaiZe already tracks EvidenceVersion (counter) for staleness; this adds a
-- cryptographic hash over the evidence identity fields so any post-hoc edit to a
-- proof is detectable at report time (hash mismatch -> flagged red), independent
-- of the version counter which can drift or be bumped.
-- Existing rows keep '' (unhashed) -> report-time verification treats '' as
-- "needs re-hash", never silently passes.
ALTER TABLE findings ADD COLUMN IF NOT EXISTS evidence_hash TEXT NOT NULL DEFAULT '';
