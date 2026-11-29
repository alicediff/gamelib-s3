// gamelib-gate — 门禁分发 Worker
// 作用：<slug>.你的域名 → 私有 Tigris 桶里 <slug>/ 前缀的文件。
// 先验口令 cookie（父域名级，一次登录全站通用），通过后用 S3 密钥签名回源取文件。
//
// 需要在 Cloudflare 后台配置的变量（Settings → Variables and Secrets）：
//   Secrets（加密）：S3_ACCESS_KEY_ID、S3_SECRET_ACCESS_KEY、GATE_PASSWORD
//   普通变量：S3_BUCKET=mytesy、COOKIE_DOMAIN=example.com
//   可选普通变量：S3_ENDPOINT=https://t3.storage.dev（默认即此）、S3_REGION=auto

const SESSION_MSG = "gamelib-gate-ok";
const COOKIE_NAME = "gate";
const COOKIE_MAX_AGE = 2592000; // 30 天

function hex(buf) {
  return [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

async function sha256Hex(text) {
  return hex(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(text)));
}

async function hmacBytes(keyBytes, text) {
  const key = await crypto.subtle.importKey("raw", keyBytes, { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  return new Uint8Array(await crypto.subtle.sign("HMAC", key, new TextEncoder().encode(text)));
}

async function hmacHex(keyText, text) {
  return hex(await hmacBytes(new TextEncoder().encode(keyText), text));
}

function timingSafeEqual(a, b) {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}

async function sessionCookieValue(env) {
  const secret = env.SESSION_SECRET || env.GATE_PASSWORD;
  return hmacHex(secret, SESSION_MSG);
}

function parseCookies(request) {
  const out = {};
  const raw = request.headers.get("Cookie") || "";
  for (const part of raw.split(";")) {
    const i = part.indexOf("=");
    if (i > 0) out[part.slice(0, i).trim()] = part.slice(i + 1).trim();
  }
  return out;
}

async function isAuthorized(request, env) {
  const cookies = parseCookies(request);
  if (!cookies[COOKIE_NAME]) return false;
  return timingSafeEqual(cookies[COOKIE_NAME], await sessionCookieValue(env));
}

function loginPage(message) {
  return `<!DOCTYPE html>
<html lang="zh-CN"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>游戏库 · 请输入口令</title></head>
<body style="font-family: sans-serif; max-width: 22rem; margin: 12vh auto; padding: 0 1rem;">
<h2>🎮 游戏库</h2>
${message ? `<p style="color:#c00;">${message}</p>` : ""}
<form method="POST" action="/__login">
<input type="password" name="password" placeholder="口令" autofocus
  style="width:100%; padding:.6rem; font-size:1rem; box-sizing:border-box;">
<button type="submit" style="width:100%; padding:.6rem; margin-top:.6rem; font-size:1rem;">进入</button>
</form></body></html>`;
}

function htmlResponse(html, status, extraHeaders) {
  return new Response(html, {
    status,
    headers: { "Content-Type": "text/html; charset=utf-8", ...(extraHeaders || {}) },
  });
}

// ---- S3 SigV4（header 签名，GET/HEAD）----
async function s3Fetch(env, method, key, clientHeaders) {
  const endpoint = env.S3_ENDPOINT || "https://t3.storage.dev";
  const region = env.S3_REGION || "auto";
  const bucket = env.S3_BUCKET;
  const host = endpoint.replace(/^https?:\/\//, "");
  const path = "/" + bucket + "/" + key.split("/").map(encodeURIComponent).join("/");

  const now = new Date();
  const amzDate = now.toISOString().replace(/[-:]/g, "").replace(/\.\d{3}/, "");
  const dateStamp = amzDate.slice(0, 8);
  const payloadHash = await sha256Hex("");

  const headers = {
    host,
    "x-amz-content-sha256": payloadHash,
    "x-amz-date": amzDate,
  };
  const signedNames = Object.keys(headers).sort();
  const canonicalHeaders = signedNames.map((n) => `${n}:${headers[n]}\n`).join("");
  const canonicalRequest = [method, path, "", canonicalHeaders, signedNames.join(";"), payloadHash].join("\n");
  const scope = `${dateStamp}/${region}/s3/aws4_request`;
  const stringToSign = ["AWS4-HMAC-SHA256", amzDate, scope, await sha256Hex(canonicalRequest)].join("\n");

  let k = await hmacBytes(new TextEncoder().encode("AWS4" + env.S3_SECRET_ACCESS_KEY), dateStamp);
  k = await hmacBytes(k, region);
  k = await hmacBytes(k, "s3");
  k = await hmacBytes(k, "aws4_request");
  const signature = hex(await hmacBytes(k, stringToSign));

  headers["Authorization"] =
    `AWS4-HMAC-SHA256 Credential=${env.S3_ACCESS_KEY_ID}/${scope}, ` +
    `SignedHeaders=${signedNames.join(";")}, Signature=${signature}`;

  // 透传 Range / 条件请求头（IPFS 组的分段拉取、浏览器缓存校验都靠它）
  for (const h of ["range", "if-none-match", "if-modified-since"]) {
    const v = clientHeaders.get(h);
    if (v) headers[h] = v;
  }

  return fetch(endpoint + path, { method, headers });
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const host = url.hostname;
    const slug = host.split(".")[0];
    if (!slug || host.split(".").length < 3) {
      return new Response("not found", { status: 404 });
    }

    // 登录 / 登出
    if (url.pathname === "/__login") {
      if (request.method === "POST") {
        const form = await request.formData();
        const pw = String(form.get("password") || "");
        const expected = await sha256Hex(env.GATE_PASSWORD || "");
        const given = await sha256Hex(pw);
        if (!timingSafeEqual(given, expected)) {
          return htmlResponse(loginPage("口令不对，再试一次。"), 401);
        }
        const value = await sessionCookieValue(env);
        return new Response(null, {
          status: 302,
          headers: {
            Location: "/",
            "Set-Cookie":
              `${COOKIE_NAME}=${value}; Domain=${env.COOKIE_DOMAIN}; Path=/; ` +
              `Max-Age=${COOKIE_MAX_AGE}; HttpOnly; Secure; SameSite=Lax`,
          },
        });
      }
      return htmlResponse(loginPage(""), 200);
    }
    if (url.pathname === "/__logout") {
      return new Response(null, {
        status: 302,
        headers: {
          Location: "/__login",
          "Set-Cookie":
            `${COOKIE_NAME}=; Domain=${env.COOKIE_DOMAIN}; Path=/; Max-Age=0; HttpOnly; Secure; SameSite=Lax`,
        },
      });
    }

    // 门禁校验
    if (!(await isAuthorized(request, env))) {
      return htmlResponse(loginPage("先输口令再进。"), 401);
    }

    if (request.method !== "GET" && request.method !== "HEAD") {
      return new Response("method not allowed", { status: 405 });
    }

    // 路径 → 桶内 key：<slug><pathname>，目录自动补 index.html
    let pathname = decodeURIComponent(url.pathname);
    if (pathname.endsWith("/")) pathname += "index.html";
    const key = slug + pathname;

    const resp = await s3Fetch(env, request.method, key, request.headers);
    if (resp.status === 404) {
      return new Response("not found", { status: 404 });
    }
    const out = new Response(resp.body, resp);
    out.headers.set("Cache-Control", "private, max-age=3600");
    return out;
  },
};
