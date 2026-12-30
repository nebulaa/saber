// Every request passes these checks before Next.js sees it, static assets included.
import { createHash, randomBytes, timingSafeEqual } from "node:crypto";
import { createServer } from "node:http";
import next from "next";

const port = Number(process.env.PORT);
const token = process.env.SABER_DASHBOARD_TOKEN ?? "";
delete process.env.SABER_DASHBOARD_TOKEN;
// Stands in for the token in the first URL that presents it, then stops working.
let once = process.env.SABER_DASHBOARD_ONCE ?? "";
delete process.env.SABER_DASHBOARD_ONCE;
if (!Number.isInteger(port) || port < 1 || port > 65535 || token.length < 32) {
  console.error("start the dashboard with: saber dashboard");
  process.exit(1);
}

const hosts = new Set([`127.0.0.1:${port}`, `localhost:${port}`]);
// Cookies are shared between ports, so the port is part of the name.
const cookie = `saber_token_${port}`;
const digest = (s) => createHash("sha256").update(s).digest();
const valid = (s) => timingSafeEqual(digest(s), digest(token));
const spend = (s) => {
  if (once.length < 32 || !timingSafeEqual(digest(s), digest(once))) return false;
  once = "";
  return true;
};
const hasCookie = (header = "") => header.split(";").some((c) => {
  const [name, value = ""] = c.trim().split("=");
  return name === cookie && valid(value);
});

const app = next({ dir: import.meta.dirname, dev: false, hostname: "127.0.0.1", port });
await app.prepare();
const handle = app.getRequestHandler();

function refuse(res, status, message) {
  res.writeHead(status, { "content-type": "text/plain; charset=utf-8" });
  res.end(`${message}\n`);
}

const server = createServer((req, res) => {
  const nonce = randomBytes(16).toString("base64");
  const csp = `default-src 'none'; script-src 'nonce-${nonce}' 'strict-dynamic'; style-src 'self'; img-src 'self'; font-src 'self'; connect-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'`;
  res.setHeader("Content-Security-Policy", csp);
  res.setHeader("X-Content-Type-Options", "nosniff");
  res.setHeader("X-Frame-Options", "DENY");
  res.setHeader("Referrer-Policy", "no-referrer");
  res.setHeader("Cross-Origin-Opener-Policy", "same-origin");
  res.setHeader("Cross-Origin-Resource-Policy", "same-origin");
  res.setHeader("Permissions-Policy", "camera=(), microphone=(), geolocation=()");
  res.setHeader("Cache-Control", "no-store");

  const host = req.headers.host ?? "";
  if (!hosts.has(host)) return refuse(res, 421, "unknown host");
  if (req.headers.origin && req.headers.origin !== `http://${host}`) return refuse(res, 403, "cross-origin request");
  if (req.method !== "GET" && req.method !== "HEAD") return refuse(res, 405, "read only");
  if (!req.url?.startsWith("/")) return refuse(res, 400, "bad request");

  const url = new URL(`http://${host}${req.url}`);
  const offered = url.searchParams.get("token");
  if (offered !== null) {
    if (!valid(offered) && !spend(offered)) return refuse(res, 401, "bad token");
    url.searchParams.delete("token");
    res.writeHead(303, {
      "set-cookie": `${cookie}=${token}; Path=/; HttpOnly; SameSite=Strict`,
      // Collapse leading slashes so the target cannot name another host.
      location: url.pathname.replace(/^\/+/, "/") + url.search,
    });
    return res.end();
  }
  if (!hasCookie(req.headers.cookie)) return refuse(res, 401, "token required: open the URL printed by saber dashboard");

  // Next.js takes the script nonce from the request's policy.
  req.headers["content-security-policy"] = csp;
  handle(req, res);
});
server.on("upgrade", (_req, socket) => socket.destroy());
server.on("error", (e) => {
  console.error(`error: ${e.message}`);
  process.exit(1);
});
server.listen(port, "127.0.0.1", () => process.send?.("ready"));
