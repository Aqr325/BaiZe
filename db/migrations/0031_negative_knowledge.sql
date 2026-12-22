-- 死胡同账本（负面知识）—— Suijin「记忆跨局，死胡同不重复踩」的落地。
-- 记录已知不可行/误报/死凭据/被禁pattern，跨会话绕开雷区；
-- 「污染清洗」：已知死胡同不得以「新发现」面目复活。
-- expires_at NULL=永久；默认 90 天可复测（Suijin 同款）。
CREATE TABLE IF NOT EXISTS negative_knowledge (
    id          BIGSERIAL PRIMARY KEY,
    category    TEXT NOT NULL DEFAULT '',
    fingerprint TEXT NOT NULL DEFAULT '',
    label       TEXT NOT NULL DEFAULT '',
    reason      TEXT NOT NULL DEFAULT '',
    confidence  TEXT NOT NULL DEFAULT 'high',
    expires_at  TIMESTAMPTZ,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_negative_knowledge_cat_fp ON negative_knowledge (category, fingerprint);
CREATE INDEX IF NOT EXISTS idx_negative_knowledge_expires ON negative_knowledge (expires_at);
