import { json, err, preflight, verifyPassword, newToken, nowIso, buildUserStatus, ensureSchema, dbError } from "../../lib/auth.js";

// POST /api/login —— 网页与桌面客户端共用
export async function onRequest({ request, env }) {
  const guard = preflight(request, "POST");
  if (guard) return guard;

  let body;
  try { body = await request.json(); } catch (_) { return err("请求格式错误"); }

  const email = String(body.email || "").trim().toLowerCase();
  const password = String(body.password || "");
  const deviceId = String(body.device_id || "desktop-default").slice(0, 120);
  if (email.length > 254 || password.length > 256) return err("请求参数过长");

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

  // 抑制账号共享 / 清理僵尸会话：同一账号最多同时保留 2 个有效 token。
  // 把账号密码发给一群人会互相把对方挤下线（需重新登录）；正常用户
  // 「家里一台 + 实验室一台」不受影响。被挤下线只是重新登录，不是封号。
  await env.DB.prepare(
    "DELETE FROM sessions WHERE user_id = ? AND token NOT IN " +
    "(SELECT token FROM sessions WHERE user_id = ? ORDER BY rowid DESC LIMIT 2)"
  ).bind(user.id, user.id).run();

  return json({ token, user: buildUserStatus(user) });
}
