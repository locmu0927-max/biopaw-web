import { json, err, preflight, verifyPassword, newToken, nowIso, buildUserStatus, ensureSchema, dbError } from "../../lib/auth.js";

// POST /api/login —— 网页与桌面客户端共用
export async function onRequest({ request, env }) {
  const guard = preflight(request, "POST");
  if (guard) return guard;

  let body;
  try { body = await request.json(); } catch (_) { return err("请求格式错误"); }

  const email = String(body.email || "").trim().toLowerCase();
  const password = String(body.password || "");
  const deviceId = String(body.device_id || "desktop-default");

  const schema = await ensureSchema(env);
  if (schema) return dbError(schema);

  const user = await env.DB.prepare("SELECT * FROM users WHERE email = ?").bind(email).first();
  if (!user || !(await verifyPassword(password, user.password_hash))) {
    return err("账号或密码错误", 401);
  }

  const token = newToken();
  await env.DB.prepare(
    "INSERT INTO sessions (token, user_id, device_id, created_at) VALUES (?, ?, ?, ?)"
  ).bind(token, user.id, deviceId, nowIso()).run();

  return json({ token, user: buildUserStatus(user) });
}
