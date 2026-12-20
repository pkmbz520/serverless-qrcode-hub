// 工具函数
function getChinaDate() {
  const now = new Date(Date.now() + 8 * 3600 * 1000);
  return now.toISOString().split("T")[0];
}

function randomStr(len = 8) {
  const chars = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
  let res = "";
  for (let i = 0; i < len; i++) {
    res += chars[Math.floor(Math.random() * chars.length)];
  }
  return res;
}

// 鉴权
async function isSuperAdmin(env, token) {
  if (!token || !env?.DB) return false;
  const row = await env.DB.prepare(`SELECT * FROM user WHERE token = ? AND is_super = 1`).bind(token).first();
  return !!row;
}
async function isAdmin(env, token) {
  if (!token || !env?.DB) return false;
  const row = await env.DB.prepare(`SELECT * FROM user WHERE token = ?`).bind(token).first();
  return !!row;
}

// R2：接收前端上传二维码、读取、删除
async function handleR2(req, env) {
  if (!env?.QR_BUCKET) return Response.json({ ok: false, msg: "R2 绑定未配置" }, { status: 500 });
  const u = new URL(req.url);
  if (req.method === "POST" && u.pathname === "/api/r2/qr-save") {
    const body = await req.json().catch(() => null);
    if (!body || !body.png || !body.name)
      return Response.json({ ok: false, msg: "参数缺失" }, { status: 400 });
    const key = `qrimg/${getChinaDate()}/${randomStr(12)}-${body.name}`;
    const bin = Uint8Array.from(atob(body.png), c => c.charCodeAt(0));
    await env.QR_BUCKET.put(key, bin, { httpMetadata: { contentType: "image/png" } });
    return Response.json({ ok: true, key, url: `${u.origin}/r2/${key}` });
  }
  if (req.method === "GET" && u.pathname.startsWith("/r2/")) {
    const key = u.pathname.replace("/r2/", "");
    const obj = await env.QR_BUCKET.get(key);
    if (!obj) return new Response("Not Found", { status: 404 });
    return new Response(obj.body, {
      headers: {
        "Content-Type": obj.httpMetadata?.contentType || "image/png",
        "Cache-Control": "public,max-age=86400"
      }
    });
  }
  if (req.method === "DELETE" && u.pathname === "/api/r2/delete") {
    if (!await isAdmin(env, req.headers.get("authorization")))
      return Response.json({ ok: false, msg: "无权限" }, { status: 403 });
    const key = u.searchParams.get("key");
    if (!key) return Response.json({ ok: false, msg: "缺少key" }, { status: 400 });
    await env.QR_BUCKET.delete(key);
    return Response.json({ ok: true });
  }
  return new Response("R2 route not found", { status: 404 });
}

// 注册码管理（仅超管）
async function handleInviteCode(req, env) {
  if (!env?.DB) return Response.json({ ok: false, msg: "D1 数据库绑定未配置" }, { status: 500 });
  const u = new URL(req.url);
  const token = req.headers.get("authorization");
  if (!await isSuperAdmin(env, token))
    return Response.json({ ok: false, msg: "仅超管可操作" }, { status: 403 });

  if (req.method === "GET" && u.pathname === "/api/invite-code/list") {
    const list = await env.DB.prepare(`SELECT * FROM invite_code ORDER BY created_at DESC`).all();
    return Response.json({ ok: true, data: list.results });
  }
  if (req.method === "POST" && u.pathname === "/api/invite-code/add") {
    const body = await req.json().catch(() => null);
    if (!body?.code)
      return Response.json({ ok: false, msg: "code必填" }, { status: 400 });
    await env.DB.prepare(
      `INSERT INTO invite_code (code, expire_time, max_use, used_count, created_at) VALUES (?,?,?,0,?)`
    ).bind(body.code, body.expire_time || null, body.max_use || 1, Date.now()).run();
    return Response.json({ ok: true });
  }
  if (req.method === "DELETE" && u.pathname === "/api/invite-code/delete") {
    const code = u.searchParams.get("code");
    if (!code) return Response.json({ ok: false, msg: "缺少code" }, { status: 400 });
    await env.DB.prepare(`DELETE FROM invite_code WHERE code = ?`).bind(code).run();
    return Response.json({ ok: true });
  }
  return Response.json({ ok: false, msg: "路由不存在" }, { status: 404 });
}

// 登录、注册
async function handleAuth(req, env) {
  if (!env?.DB) return Response.json({ ok: false, msg: "D1 数据库绑定未配置" }, { status: 500 });
  const u = new URL(req.url);
  if (req.method === "POST" && u.pathname === "/api/auth/login") {
    const body = await req.json().catch(() => null);
    if (!body?.username || !body?.password)
      return Response.json({ ok: false, msg: "账号密码不能为空" }, { status: 400 });
    const user = await env.DB.prepare(`SELECT * FROM user WHERE username = ? AND password = ?`)
      .bind(body.username, body.password).first();
    if (!user) return Response.json({ ok: false, msg: "账号或密码错误" }, { status: 401 });
    return Response.json({
      ok: true,
      token: user.token,
      is_super: !!user.is_super,
      is_admin: !!user.is_admin,
      disabled: !!user.disabled
    });
  }

  if (req.method === "POST" && u.pathname === "/api/auth/register") {
    const body = await req.json().catch(() => null);
    if (!body?.username || !body?.password || !body?.invite_code)
      return Response.json({ ok: false, msg: "参数不全" }, { status: 400 });

    const nowTs = Date.now();
    const inviteRow = await env.DB.prepare(`SELECT * FROM invite_code WHERE code = ?`)
      .bind(body.invite_code).first();
    if (!inviteRow) return Response.json({ ok: false, msg: "注册码无效" }, { status: 400 });
    if (inviteRow.expire_time && nowTs > inviteRow.expire_time)
      return Response.json({ ok: false, msg: "注册码已过期" }, { status: 400 });
    if (inviteRow.used_count >= inviteRow.max_use)
      return Response.json({ ok: false, msg: "注册码使用次数已满" }, { status: 400 });

    const existUser = await env.DB.prepare(`SELECT 1 FROM user WHERE username = ?`)
      .bind(body.username).first();
    if (existUser) return Response.json({ ok: false, msg: "用户名已存在" }, { status: 400 });

    const userToken = randomStr(32);
    await env.DB.prepare(
      `INSERT INTO user (username, password, token, is_super, is_admin, disabled, created_at)
       VALUES (?,?,?,0,0,0,?)`
    ).bind(body.username, body.password, userToken, nowTs).run();

    await env.DB.prepare(`UPDATE invite_code SET used_count = used_count + 1 WHERE code = ?`)
      .bind(body.invite_code).run();

    return Response.json({ ok: true, token: userToken });
  }
  return Response.json({ ok: false, msg: "auth 路由不匹配" }, { status: 404 });
}

// 短链 CRUD：qr_url 由前端传进来
async function handleLinkApi(req, env) {
  if (!env?.DB) return Response.json({ ok: false, msg: "D1 数据库绑定未配置" }, { status: 500 });
  const u = new URL(req.url);
  const token = req.headers.get("authorization");
  const userRow = await env.DB.prepare(`SELECT * FROM user WHERE token = ?`).bind(token).first();
  if (!userRow || userRow.disabled === 1)
    return Response.json({ ok: false, msg: "未登录或账号已禁用" }, { status: 403 });

  if (req.method === "GET" && u.pathname === "/api/link/list") {
    let rows;
    if (userRow.is_super || userRow.is_admin) {
      rows = await env.DB.prepare(`SELECT * FROM link ORDER BY created_at DESC`).all();
    } else {
      rows = await env.DB.prepare(`SELECT * FROM link WHERE owner = ? ORDER BY created_at DESC`)
        .bind(userRow.username).all();
    }
    return Response.json({ ok: true, data: rows.results });
  }

  if (req.method === "POST" && u.pathname === "/api/link/add") {
    const body = await req.json().catch(() => null);
    if (!body?.target || !body?.qr_url)
      return Response.json({ ok: false, msg: "目标链接和二维码地址必填" }, { status: 400 });
    const slug = body.slug && body.slug.trim() ? body.slug.trim() : randomStr(6);
    const existSlug = await env.DB.prepare(`SELECT 1 FROM link WHERE slug = ?`).bind(slug).first();
    if (existSlug) return Response.json({ ok: false, msg: "短链标识已占用" }, { status: 400 });

    await env.DB.prepare(`INSERT INTO link (slug, target, qr_url, owner, created_at)
      VALUES (?,?,?,?,?)`)
      .bind(slug, body.target, body.qr_url, userRow.username, Date.now()).run();
    return Response.json({ ok: true, slug, qr_url: body.qr_url });
  }

  if (req.method === "POST" && u.pathname === "/api/link/update") {
    const body = await req.json().catch(() => null);
    if (!body?.id || !body?.target || !body?.qr_url)
      return Response.json({ ok: false, msg: "参数不全" }, { status: 400 });
    const link = await env.DB.prepare(`SELECT * FROM link WHERE id = ?`).bind(body.id).first();
    if (!link) return Response.json({ ok: false, msg: "短链不存在" }, { status: 404 });
    if (!userRow.is_super && !userRow.is_admin && link.owner !== userRow.username)
      return Response.json({ ok: false, msg: "无权修改" }, { status: 403 });

    await env.DB.prepare(`UPDATE link SET target = ?, qr_url = ? WHERE id = ?`)
      .bind(body.target, body.qr_url, body.id).run();
    return Response.json({ ok: true, qr_url: body.qr_url });
  }

  if (req.method === "DELETE" && u.pathname === "/api/link/delete") {
    const id = u.searchParams.get("id");
    if (!id) return Response.json({ ok: false, msg: "缺少id" }, { status: 400 });
    const link = await env.DB.prepare(`SELECT * FROM link WHERE id = ?`).bind(id).first();
    if (!link) return Response.json({ ok: false, msg: "短链不存在" }, { status: 404 });
    if (!userRow.is_super && !userRow.is_admin && link.owner !== userRow.username)
      return Response.json({ ok: false, msg: "无权删除" }, { status: 403 });

    if (link.qr_url && env.QR_BUCKET) {
      const prefix = `${u.origin}/r2/`;
      if (link.qr_url.startsWith(prefix)) {
        const qrPath = link.qr_url.replace(prefix, "");
        await env.QR_BUCKET.delete(qrPath);
      }
    }
    await env.DB.prepare(`DELETE FROM link WHERE id = ?`).bind(id).run();
    return Response.json({ ok: true });
  }
  return Response.json({ ok: false, msg: "link api 不匹配" }, { status: 404 });
}

// 短链跳转
async function handleRedirect(req, env) {
  if (!env?.DB) return new Response("DB 未配置，无法跳转", { status: 500 });
  const u = new URL(req.url);
  const slug = u.pathname.replace("/", "").trim();
  if (!slug || slug === "") return new Response("Not found", { status: 404 });
  const link = await env.DB.prepare(`SELECT target FROM link WHERE slug = ?`).bind(slug).first();
  if (!link) return new Response("Not found", { status: 404 });
  return Response.redirect(link.target, 302);
}

// 主入口 + 全局捕获加固
export default {
  async fetch(request, env) {
    try {
      const url = new URL(request.url);
      const p = url.pathname;

      if (p.startsWith("/api/invite-code")) return handleInviteCode(request, env);
      if (p.startsWith("/api/r2") || p.startsWith("/r2/")) return handleR2(request, env);
      if (p.startsWith("/api/auth")) return handleAuth(request, env);
      if (p.startsWith("/api/link")) return handleLinkApi(request, env);

      if (p === "/" || p === "/login" || p === "/admin.html" || p === "/login.html") {
        if (env.ASSETS) {
          return env.ASSETS.fetch(request);
        } else {
          return new Response("Assets 未绑定，无法返回页面。请配置 Workers Assets。", { status: 200 });
        }
      }

      return handleRedirect(request, env);
    } catch (err) {
      console.error("Worker catch error:", err);
      return new Response(`Worker Error: ${err.message}\nStack: ${err.stack}`, { status: 500 });
    }
  }
};
