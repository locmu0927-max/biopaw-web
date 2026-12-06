// /api/* 统一兜底中间件（Pages Functions）
// 目的：把「接口没跑起来时静默返回首页 HTML」变成明确的 JSON 失败。
// Cloudflare Functions 免费额度超限、路由未匹配、Function 抛未捕获异常时，
// 请求可能被静态层兜底成 200 text/html（SPA fallback）。客户端拿到 HTML
// 固然会解析失败而拒绝分析，但错误信息莫名其妙，且存在被误判为「通过」的
// 错觉空间。这里强制：/api/* 的响应必须是来自本服务 Function 的 JSON。
const SAFE_HEADERS = {
  "Content-Type": "application/json; charset=utf-8",
  "Cache-Control": "no-store, no-cache, must-revalidate, max-age=0",
  "X-Content-Type-Options": "nosniff",
};

function apiError(status, detail) {
  return new Response(JSON.stringify({ detail }), { status, headers: SAFE_HEADERS });
}

export async function onRequest({ request, next }) {
  const path = new URL(request.url).pathname;
  // 静态页面完全不经过本逻辑，不消耗 Functions 额度。
  if (!path.startsWith("/api/")) return next();

  try {
    const res = await next();
    const ct = (res.headers.get("Content-Type") || "").toLowerCase();
    if (!ct.includes("application/json")) {
      // 没拿到有效接口响应 = 明确失败，绝不 fallback 成首页 HTML。
      return apiError(503, "账号服务暂不可用，请稍后重试");
    }
    const h = new Headers(res.headers);
    h.set("Cache-Control", "no-store, no-cache, must-revalidate, max-age=0");
    h.set("X-Content-Type-Options", "nosniff");
    h.set("X-Biopaw-Api", "1");
    return new Response(res.body, {
      status: res.status,
      statusText: res.statusText,
      headers: h,
    });
  } catch (_) {
    return apiError(503, "账号服务异常，请稍后重试");
  }
}
