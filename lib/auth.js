// BIOPAW 账号 API 公共库（Cloudflare Pages Functions + D1，免费额度内）
// 与 server/auth_server.py 的数据格式 / 密码哈希完全兼容：PBKDF2-SHA256 100000 轮，salt$hexdigest
// 本文件位于 functions/ 目录之外，不会被 Pages 当作路由暴露。

const enc = new TextEncoder();

export const CORS_HEADERS = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
  "Access-Control-Allow-Headers": "Authorization, Content-Type",
  "Content-Type": "application/json; charset=utf-8",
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
  if (!token) return null;
  return await env.DB.prepare(
    "SELECT u.* FROM sessions s JOIN users u ON u.id = s.user_id WHERE s.token = ?"
  ).bind(token).first();
}
