import { json, err, preflight, getSessionUser, buildUserStatus, ensureSchema, dbError } from "../../lib/auth.js";

// POST /api/consume —— 分析前的服务端权益校验（未开通会员一律拒绝，无本地绕过）
// 注意：客户端只在拿到本接口 HTTP 200 时才开始分析，任何 4xx/5xx/非 JSON
// 响应都会抛错并被 _check_and_consume_quota 拒绝，属于 fail-closed。
export async function onRequest({ request, env }) {
  const guard = preflight(request, "POST");
  if (guard) return guard;

  let body;
  try { body = await request.json(); } catch (_) { body = {}; }
  const rawCount = Number(body.count ?? 1);
  // 下限 1、上限 100：拒绝 NaN/Infinity/负数，也防止超大 count 造成异常扣减。
  const count = Number.isFinite(rawCount) ? Math.min(100, Math.max(1, Math.floor(rawCount))) : 1;

  const schema = await ensureSchema(env);
  if (schema) return dbError(schema);

  const user = await getSessionUser(env, request);
  if (!user) return err("未登录或登录已失效", 401);

  const status = buildUserStatus(user);
  if (!status.can_use) {
    return err("当前账号未开通会员（示例视频可免费体验；分析自有视频请开通会员）", 403);
  }
  if (status.is_vip_active) {
    return json({ allowed: true, charged: 0, user: status });
  }

  const newQuota = Number(user.free_quota || 0) - count;
  if (newQuota < 0) return err("当前账号未开通会员，无法分析自有视频", 403);

  await env.DB.prepare("UPDATE users SET free_quota = ? WHERE id = ?").bind(newQuota, user.id).run();
  const updated = await env.DB.prepare("SELECT * FROM users WHERE id = ?").bind(user.id).first();
  return json({ allowed: true, charged: count, user: buildUserStatus(updated) });
}
