import { json, err, preflight, getSessionUser, buildUserStatus, ensureSchema, dbError } from "../../lib/auth.js";

// GET /api/me —— 查询当前登录账号的会员状态
export async function onRequest({ request, env }) {
  const guard = preflight(request, "GET");
  if (guard) return guard;

  const schema = await ensureSchema(env);
  if (schema) return dbError(schema);

  const user = await getSessionUser(env, request);
  if (!user) return err("未登录或登录已失效", 401);
  return json({ user: buildUserStatus(user) });
}
