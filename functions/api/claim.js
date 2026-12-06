import { json, err, getSessionUser, ensureSchema, dbError, nowIso, rateLimit, CORS_HEADERS } from "../../lib/auth.js";

// /api/claim —— 付款登记 + 自助领取兑换码
//
// 背景：微信「个人静态收款码」没有支付回调，卖家无法主动联系付款人。
// 因此由买家在官网自助完成闭环：付款 -> 登记 -> 卖家核对微信账单 ->
// 卖家把「绑定该邮箱的兑换码」写入 D1 -> 买家回到官网查询并一键兑换。
//
// 零白嫖红线：
//  1. 本接口永远不生成兑换码、不写 users 表、不改任何会员到期时间；
//     登记一条记录不产生任何权益，付款截图 / 登记记录本身都不能开通会员。
//  2. 套餐金额由服务端常量决定，前端传的金额一律不采信。
//  3. 登记邮箱取自登录态（不可手填），兑换码也绑定同一邮箱。
//  4. 查询只返回「绑定当前登录邮箱、且未被使用」的码，看不到别人的码。
//  5. 任何数据库异常一律 503，绝不降级为放行。

const PLANS = {
  month:    { amount: 99,  days: 30,  label: "月卡" },
  year:     { amount: 599, days: 365, label: "年卡" },
  lifetime: { amount: 800, days: 0,   label: "终身会员" },
};

export async function onRequest({ request, env }) {
  if (request.method === "OPTIONS") {
    return new Response(null, { status: 204, headers: CORS_HEADERS });
  }
  if (request.method !== "POST" && request.method !== "GET") {
    return err("Method Not Allowed", 405);
  }

  const schema = await ensureSchema(env);
  if (schema) return dbError(schema);

  const user = await getSessionUser(env, request);
  if (!user) return err("请先登录要开通的账号", 401);

  if (request.method === "POST") return submitClaim(request, env, user);
  return readClaims(env, user);
}

async function submitClaim(request, env, user) {
  let body;
  try { body = await request.json(); } catch (_) { return err("请求格式错误"); }

  const plan = String(body.plan || "");
  const cfg = PLANS[plan];
  if (!cfg) return err("套餐无效");
  const paidAt = String(body.paid_at || "").trim().slice(0, 64);
  const note = String(body.note || "").trim().slice(0, 120);

  // 按账号限流：10 分钟最多 3 次登记，防止有人刷满待核对清单
  if (!(await rateLimit(env, "claim:" + user.email, 3, 600000))) {
    return err("提交过于频繁，请稍后再试", 429);
  }

  try {
    const recent = await env.DB.prepare(
      "SELECT created_at FROM payment_claims WHERE email = ? AND plan = ? ORDER BY id DESC LIMIT 1"
    ).bind(user.email, plan).first();
    if (recent && recent.created_at && recent.created_at > new Date(Date.now() - 30 * 60000).toISOString()) {
      return err("相同套餐已有待核对的付款登记，请勿重复提交", 409);
    }
    await env.DB.prepare(
      "INSERT INTO payment_claims (email, plan, amount, paid_at, note, created_at) VALUES (?, ?, ?, ?, ?, ?)"
    ).bind(user.email, plan, cfg.amount, paidAt, note, nowIso()).run();
  } catch (e) {
    return err("付款登记失败，请稍后重试", 503);
  }

  return json({
    ok: true,
    message: "登记已提交，请等待核对到账；核对后回到本页点「查询我的兑换码」领取",
  });
}

async function readClaims(env, user) {
  try {
    const claims = await env.DB.prepare(
      "SELECT id, plan, amount, paid_at, note, created_at FROM payment_claims WHERE email = ? ORDER BY id DESC LIMIT 5"
    ).bind(user.email).all();
    const codes = await env.DB.prepare(
      "SELECT code, plan, days, created_at FROM redeem_codes " +
      "WHERE lower(bound_email) = lower(?) AND used_at IS NULL ORDER BY created_at DESC LIMIT 5"
    ).bind(user.email).all();
    return json({
      claims: (claims && claims.results) || [],
      codes: (codes && codes.results) || [],
    });
  } catch (e) {
    return err("订单查询失败，请稍后重试", 503);
  }
}
