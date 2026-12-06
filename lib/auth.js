// BIOPAW 账号 API 公共库（Cloudflare Pages Functions + D1，免费额度内）
// 与 server/auth_server.py 的数据格式 / 密码哈希完全兼容：PBKDF2-SHA256 100000 轮，salt$hexdigest
// 本文件位于 functions/ 目录之外，不会被 Pages 当作路由暴露。

const enc = new TextEncoder();

// 所有账号响应一律禁止缓存：若 CDN / 浏览器缓存了 /api/me 或 /api/consume 的
// 成功响应，就可能出现「断网或接口故障时拿到旧的成功结果」这类伪放行。
export const CORS_HEADERS = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
  "Access-Control-Allow-Headers": "Authorization, Content-Type",
  "Content-Type": "application/json; charset=utf-8",
  "Cache-Control": "no-store, no-cache, must-revalidate, max-age=0",
  "Pragma": "no-cache",
  "X-Content-Type-Options": "nosniff",
  "Referrer-Policy": "no-referrer",
};

export function json(obj, status = 200) {
  return new Response(JSON.stringify(obj), { status, headers: CORS_HEADERS });
}

export function err(detail, status = 400) {
  return json({ detail }, status);
}

export function preflight(request, allowedMethod) {
  if (request.method === "OPTIONS") return new Response(null, { status: 204, headers: CORS_HEADERS });
  if (request.method !== allowedMethod) return err("Method Not Allowed", 405);
  return null;
}

function hex(bytes) {
  return Array.from(bytes, (x) => x.toString(16).padStart(2, "0")).join("");
}

export async function hashPassword(password, salt = null) {
  if (!salt) salt = hex(crypto.getRandomValues(new Uint8Array(16)));
  const key = await crypto.subtle.importKey("raw", enc.encode(password), "PBKDF2", false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits(
    { name: "PBKDF2", salt: enc.encode(salt), iterations: 100000, hash: "SHA-256" },
    key,
    256
  );
  return salt + "$" + hex(new Uint8Array(bits));
}

export async function verifyPassword(password, stored) {
  const i = stored.indexOf("$");
  if (i < 0) return false;
  const calc = await hashPassword(password, stored.slice(0, i));
  if (calc.length !== stored.length) return false;
  let diff = 0;
  for (let k = 0; k < calc.length; k++) diff |= calc.charCodeAt(k) ^ stored.charCodeAt(k);
  return diff === 0;
}

export function newToken() {
  const b = crypto.getRandomValues(new Uint8Array(32));
  return btoa(String.fromCharCode.apply(null, b))
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/, "");
}

export function nowIso() {
  return new Date().toISOString();
}

export function buildUserStatus(row) {
  const isLifetime = !!row.is_lifetime;
  const exp = row.vip_expire_at ? new Date(row.vip_expire_at) : null;
  const isVipActive = isLifetime || (exp && exp.getTime() > Date.now());
  const freeQuota = Number(row.free_quota || 0);
  const canUse = isVipActive || freeQuota > 0;

  let planLabel;
  if (isLifetime) planLabel = "终身会员";
  else if (isVipActive) planLabel = "有效期会员（无限次分析自有视频）";
  else if (freeQuota > 0) planLabel = "额外额度（剩余 " + freeQuota + " 次）";
  else planLabel = "普通账号（仅可体验网页示例，分析自有视频需开通会员）";

  return {
    email: row.email,
    free_quota: freeQuota,
    is_lifetime: isLifetime ? 1 : 0,
    vip_expire_at: row.vip_expire_at || null,
    is_vip_active: !!isVipActive,
    can_use: canUse,
    plan_label: planLabel,
  };
}

export async function getSessionUser(env, request) {
  const h = request.headers.get("Authorization") || "";
  if (!h.startsWith("Bearer ")) return null;
  const token = h.slice(7).trim();
  // token 由本服务生成，只可能是 base64url；拒绝畸形 / 超长输入。
  if (!token || token.length > 256 || !/^[A-Za-z0-9_-]+$/.test(token)) return null;
  return await env.DB.prepare(
    "SELECT u.* FROM sessions s JOIN users u ON u.id = s.user_id WHERE s.token = ?"
  ).bind(token).first();
}

// ---------- 自动初始化：无论 D1 中是否已手工建表，都保证表结构存在 ----------
const DDL = [
  "CREATE TABLE IF NOT EXISTS users (" +
    "id INTEGER PRIMARY KEY AUTOINCREMENT," +
    "email TEXT UNIQUE NOT NULL," +
    "password_hash TEXT NOT NULL," +
    "free_quota INTEGER NOT NULL DEFAULT 0," +
    "is_lifetime INTEGER NOT NULL DEFAULT 0," +
    "vip_expire_at TEXT," +
    "created_at TEXT NOT NULL)",
  "CREATE TABLE IF NOT EXISTS sessions (" +
    "token TEXT PRIMARY KEY," +
    "user_id INTEGER NOT NULL," +
    "device_id TEXT," +
    "created_at TEXT NOT NULL," +
    "FOREIGN KEY(user_id) REFERENCES users(id))",
  "CREATE INDEX IF NOT EXISTS idx_sessions_user ON sessions(user_id)",
  // 兑换码：码绑邮箱、一码一次、核销留痕。完整码表只在本地生成，网站不保存清单。
  "CREATE TABLE IF NOT EXISTS redeem_codes (" +
    "code TEXT PRIMARY KEY," +
    "plan TEXT NOT NULL," +
    "days INTEGER NOT NULL DEFAULT 0," +
    "bound_email TEXT NOT NULL," +
    "used_at TEXT," +
    "used_by INTEGER," +
    "created_at TEXT NOT NULL)",
  // 兑换尝试记录：用于按账号限猜码频率
  "CREATE TABLE IF NOT EXISTS redeem_attempts (" +
    "id INTEGER PRIMARY KEY AUTOINCREMENT," +
    "actor TEXT NOT NULL," +
    "at_ms INTEGER NOT NULL)",
  "CREATE INDEX IF NOT EXISTS idx_redeem_attempts ON redeem_attempts(actor, at_ms)",
  // 登录 / 注册 / 付款登记的通用失败限流表（纯服务端，不依赖外部服务）
  "CREATE TABLE IF NOT EXISTS auth_attempts (" +
    "id INTEGER PRIMARY KEY AUTOINCREMENT," +
    "actor TEXT NOT NULL," +
    "at_ms INTEGER NOT NULL)",
  "CREATE INDEX IF NOT EXISTS idx_auth_attempts ON auth_attempts(actor, at_ms)",
  // 付款登记：买家付款后在官网自报订单，供卖家核对微信账单。
  // 本表绝不产生任何权益；只有卖家在 D1 中写入「绑定该邮箱的兑换码」才算开通。
  "CREATE TABLE IF NOT EXISTS payment_claims (" +
    "id INTEGER PRIMARY KEY AUTOINCREMENT," +
    "email TEXT NOT NULL," +
    "plan TEXT NOT NULL," +
    "amount INTEGER NOT NULL," +
    "paid_at TEXT," +
    "note TEXT," +
    "created_at TEXT NOT NULL)",
  "CREATE INDEX IF NOT EXISTS idx_claims_email ON payment_claims(email, id)",
];

let schemaReady = false;

export function dbBindings(env) {
  return Object.keys(env || {}).filter((k) => !k.startsWith("_")).sort();
}

export async function ensureSchema(env) {
  if (!env || !env.DB || typeof env.DB.prepare !== "function") {
    return { error: "D1_NOT_BOUND", bindings: dbBindings(env) };
  }
  if (schemaReady) return null;
  try {
    for (const sql of DDL) await env.DB.prepare(sql).run();
    schemaReady = true;
    return null;
  } catch (e) {
    return { error: "SCHEMA_FAILED", message: String((e && e.message) || e) };
  }
}

export function dbError(info) {
  if (info && info.error === "D1_NOT_BOUND") {
    return err("账号数据库未绑定（DB）。当前绑定: " + (info.bindings || []).join(","), 503);
  }
  return err("账号数据库初始化失败: " + ((info && info.message) || "unknown"), 503);
}

// Cloudflare 会在请求头里给出访客 IP；取不到时退化为同一「未知来源」桶。
// 只用于限流分桶，不作为身份凭据，也不写入任何可公开的响应。
export function clientIp(request) {
  const ip = String(
    request.headers.get("CF-Connecting-IP") ||
    request.headers.get("X-Forwarded-For") || ""
  ).split(",")[0].trim();
  return (ip && ip.length <= 64 && /^[0-9a-fA-F:.]+$/.test(ip)) ? ip : "unknown";
}

// 通用滑动窗口限流。返回 true = 放行（并已记一次），false = 拒绝。
// fail-closed：限流表异常时一律拒绝，绝不因为「查不到记录」而放行。
export async function rateLimit(env, actor, maxHits, windowMs) {
  const now = Date.now();
  const cutoff = now - windowMs;
  try {
    if (typeof env.DB.batch !== "function") {
      // 兼容极老版本 D1 绑定：退回逐条执行，异常仍一律拒绝。
      await env.DB.prepare("DELETE FROM auth_attempts WHERE at_ms < ?").bind(cutoff).run();
      const old = await env.DB.prepare(
        "SELECT COUNT(*) AS n FROM auth_attempts WHERE actor = ? AND at_ms >= ?"
      ).bind(actor, cutoff).first();
      if (Number((old && old.n) || 0) >= maxHits) return false;
      await env.DB.prepare("INSERT INTO auth_attempts (actor, at_ms) VALUES (?, ?)")
        .bind(actor, now).run();
      return true;
    }
    // 三条语句放进同一个 D1 batch（同一事务/连接）：SELECT 能读到本次与
    // 此前的写入，避免读副本延迟造成「计数一直是 0、限流形同虚设」。
    const res = await env.DB.batch([
      env.DB.prepare("DELETE FROM auth_attempts WHERE at_ms < ?").bind(cutoff),
      env.DB.prepare(
        "SELECT COUNT(*) AS n FROM auth_attempts WHERE actor = ? AND at_ms >= ?"
      ).bind(actor, cutoff),
      env.DB.prepare("INSERT INTO auth_attempts (actor, at_ms) VALUES (?, ?)")
        .bind(actor, now),
    ]);
    const part = res && res[1];
    const rows = Array.isArray(part) ? part : (part && part.results);
    const n = Number((rows && rows[0] && rows[0].n) || 0);
    return n < maxHits;
  } catch (_) {
    // fail-closed：限流组件异常时拒绝，绝不静默放行
    return false;
  }
}

// 成功动作后清掉该来源的失败计数，正常用户不会被之前的失败拖累。
export async function clearRateLimit(env, actor) {
  try {
    await env.DB.prepare("DELETE FROM auth_attempts WHERE actor = ?").bind(actor).run();
  } catch (_) {}
}
