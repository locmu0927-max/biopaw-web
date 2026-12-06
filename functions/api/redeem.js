import { json, err, preflight, getSessionUser, buildUserStatus, ensureSchema, dbError, nowIso } from "../../lib/auth.js";

// POST /api/redeem —— 兑换码换取会员权益
// 零白嫖设计：码在生成时绑定买家注册邮箱；一码一次、核销留痕；按账号限猜码；
// 到期时间一律由服务端计算并写入 D1；没有管理员账号、没有万能开关。
// 完整码表只在本地离线生成，网站不保存码清单，也不提供「凭截图开通」的入口。
export async function onRequest({ request, env }) {
  const guard = preflight(request, "POST");
  if (guard) return guard;

  let body;
  try { body = await request.json(); } catch (_) { return err("请求格式错误"); }

  const schema = await ensureSchema(env);
  if (schema) return dbError(schema);

  const user = await getSessionUser(env, request);
  if (!user) return err("请先登录要开通的账号", 401);

  // 限猜码：同一账号 60 秒内最多尝试 5 次
  const now = Date.now();
  await env.DB.prepare("DELETE FROM redeem_attempts WHERE at_ms < ?").bind(now - 60000).run();
  const tries = await env.DB.prepare(
    "SELECT COUNT(*) AS n FROM redeem_attempts WHERE actor = ? AND at_ms >= ?"
  ).bind(user.email, now - 60000).first();
  if (Number((tries && tries.n) || 0) >= 5) return err("尝试过于频繁，请稍后再试", 429);
  await env.DB.prepare("INSERT INTO redeem_attempts (actor, at_ms) VALUES (?, ?)").bind(user.email, now).run();

  const raw = String(body.code || "").trim().toUpperCase();
  const code = raw.replace(/\s/g, "");
  const compact = code.replace(/-/g, "");
  if (code.length > 40 || !/^[A-Z0-9]{16,32}$/.test(compact)) {
    return err("兑换码格式不正确");
  }

  const row = await env.DB.prepare("SELECT * FROM redeem_codes WHERE code = ?").bind(code).first();
  if (!row) return err("兑换码无效");
  if (row.used_at) return err("该兑换码已被使用");
  if (String(row.bound_email).trim().toLowerCase() !== String(user.email).trim().toLowerCase()) {
    return err("该兑换码绑定的是其他账号，无法在此账号使用");
  }

  // 条件 UPDATE 抢码，随后复查 used_by 必须是自己，防止并发重复兑换。
  // 不依赖各版本 D1 meta.changes 的字段差异。
  const claim = await env.DB.prepare(
    "UPDATE redeem_codes SET used_at = ?, used_by = ? WHERE code = ? AND used_at IS NULL"
  ).bind(nowIso(), user.id, code).run();
  if (!claim || claim.success === false) return err("兑换失败，请稍后重试", 503);
  const check = await env.DB.prepare(
    "SELECT used_at, used_by FROM redeem_codes WHERE code = ?"
  ).bind(code).first();
  if (!check || !check.used_at || Number(check.used_by) !== Number(user.id)) {
    return err("该兑换码已被使用，请换一张", 409);
  }

  const days = Math.max(0, Math.min(3650, Number(row.days || 0)));
  const isLifetime = row.plan === "lifetime" ? 1 : Number(user.is_lifetime || 0);
  let newExpire = user.vip_expire_at || null;
  if (!isLifetime && days > 0) {
    // 续费从「原到期日」与「现在」中较晚者顺延，老用户不亏，也不会靠改本机时间提前。
    const prev = user.vip_expire_at ? (new Date(user.vip_expire_at).getTime() || 0) : 0;
    const base = Math.max(now, prev);
    newExpire = new Date(base + days * 86400000).toISOString();
  }

  await env.DB.prepare(
    "UPDATE users SET is_lifetime = ?, vip_expire_at = ? WHERE id = ?"
  ).bind(isLifetime, newExpire, user.id).run();

  const updated = await env.DB.prepare("SELECT * FROM users WHERE id = ?").bind(user.id).first();
  return json({
    ok: true,
    plan: row.plan,
    message: isLifetime ? "终身会员已开通" : "会员已开通，到期时间：" + newExpire,
    user: buildUserStatus(updated),
  });
}
