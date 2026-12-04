-- BIOPAW 账号库（Cloudflare D1 / SQLite）
-- 在 Cloudflare 后台创建 D1 后执行本文件；表结构与 server/biopaw.db 完全一致，可直接迁移旧数据。
-- wrangler d1 execute biopaw-auth --remote --file=./schema.sql

CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    email TEXT UNIQUE NOT NULL,
    password_hash TEXT NOT NULL,
    free_quota INTEGER NOT NULL DEFAULT 0,
    is_lifetime INTEGER NOT NULL DEFAULT 0,
    vip_expire_at TEXT,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS sessions (
    token TEXT PRIMARY KEY,
    user_id INTEGER NOT NULL,
    device_id TEXT,
    created_at TEXT NOT NULL,
    FOREIGN KEY(user_id) REFERENCES users(id)
);
