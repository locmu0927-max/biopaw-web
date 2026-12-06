import { json, err, preflight, hashPassword, buildUserStatus, nowIso, ensureSchema, dbError, clientIp, rateLimit, clearRateLimit } from "../../lib/auth.js";

// POST /api/register —— 网页注册入口（客户端不再提供注册）
// 账号统一用邮箱：兑换码绑定的是这个账号字符串，且后续核对/发货都按它走。
// 不做邮箱验证码：注册本身不含任何权益，未付费账号一律不能分析自有视频；
// 加验证码只会挡住真实用户，而发信/短信服务需要自有域名与企业资质（要钱）。
export async function onRequest({ request, env }) {
  const guard = preflight(request, "POST");
  if (guard) return guard;

  let body;
  try { body = await request.json(); } catch (_) { return err("请求格式错误"); }

  const email = String(body.email || "").trim().toLowerCase();
  const password = String(body.password || "");
  if (email.length > 254 || password.length > 256) return err("账号或密码过长");
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) || email.length < 6) {
    return err("请使用有效邮箱注册（兑换码将绑定该邮箱对应的账号）");
  }
  if (password.length < 8) return err("密码至少 8 位，建议字母与数字混合");

  const schema = await ensureSchema(env);
  if (schema) return dbError(schema);

  // 同一来源 10 分钟内最多 5 次注册请求，抑制批量占号 / 撞库探测
  const ip = clientIp(request);
  const actor = "register:" + ip;
  if (!(await rateLimit(env, actor, 5, 600000))) {
    return err("注册过于频繁，请稍后再试", 429);
  }

  const exists = await env.DB.prepare("SELECT id FROM users WHERE email = ?").bind(email).first();
  if (exists) return err("该邮箱已注册，请直接登录");

  const pwHash = await hashPassword(password);
  await env.DB.prepare(
    "INSERT INTO users (email, password_hash, free_quota, is_lifetime, vip_expire_at, created_at) VALUES (?, ?, 0, 0, NULL, ?)"
  ).bind(email, pwHash, nowIso()).run();

  const row = await env.DB.prepare("SELECT * FROM users WHERE email = ?").bind(email).first();
  await clearRateLimit(env, actor);
  return json({
    message: "账号创建成功，示例视频可免费体验；分析自有视频请开通会员",
    user: buildUserStatus(row),
  });
}
