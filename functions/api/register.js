import { json, err, preflight, hashPassword, buildUserStatus, nowIso, ensureSchema, dbError } from "../../lib/auth.js";

// POST /api/register —— 网页注册入口（客户端不再提供注册）
export async function onRequest({ request, env }) {
  const guard = preflight(request, "POST");
  if (guard) return guard;

  let body;
  try { body = await request.json(); } catch (_) { return err("请求格式错误"); }

  const email = String(body.email || "").trim().toLowerCase();
  const password = String(body.password || "");
  if (email.length < 5 || /\s/.test(email) || password.length < 8) {
    return err("请输入有效账号（至少 5 位、不含空格）且密码至少 8 位");
  }
  if (email.length > 254 || password.length > 256) return err("账号或密码过长");

  const schema = await ensureSchema(env);
  if (schema) return dbError(schema);

  const exists = await env.DB.prepare("SELECT id FROM users WHERE email = ?").bind(email).first();
  if (exists) return err("该账号已注册");

  const pwHash = await hashPassword(password);
  await env.DB.prepare(
    "INSERT INTO users (email, password_hash, free_quota, is_lifetime, vip_expire_at, created_at) VALUES (?, ?, 0, 0, NULL, ?)"
  ).bind(email, pwHash, nowIso()).run();

  const row = await env.DB.prepare("SELECT * FROM users WHERE email = ?").bind(email).first();
  return json({
    message: "账号创建成功，示例视频可免费体验；分析自有视频请开通会员",
    user: buildUserStatus(row),
  });
}
