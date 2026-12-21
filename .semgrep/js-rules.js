// Test cases for .semgrep/js-rules.yml (semgrep --test). Deliberately vulnerable: excluded from scans.
const cp = require("child_process");
const { exec, spawn } = require("child_process");
const vm = require("vm");
const jwt = require("jsonwebtoken");

function commands(req, name) {
  // ruleid: js-command-built-from-strings
  cp.exec("ls " + req.query.dir);
  // ruleid: js-command-built-from-strings
  exec(`git log ${name}`, () => {});
  // ok: js-command-built-from-strings
  cp.exec("ls -la");
  // ok: js-command-built-from-strings
  cp.execFile("git", ["log", name]);
  // ok: js-command-built-from-strings
  /^#?([0-9a-f]{3}|[0-9a-f]{6})$/i.exec(`${name || ""}`.trim());
  // ok: js-command-built-from-strings
  cp.execSync(`docker run --rm -v ${VOLUME_NAME}:/config alpine cat /config/.env`);
  // ruleid: js-command-built-from-strings
  require("child_process").execSync(`tar xf ${name}`);
  // ruleid: js-spawn-with-shell
  spawn("ls", [name], { shell: true });
  // ok: js-spawn-with-shell
  spawn("ls", [name], { cwd: "/tmp" });
}

function evaluate(req) {
  // ruleid: js-eval-of-request-data
  eval(req.body.code);
  const expr = req.query.expr;
  // ruleid: js-eval-of-request-data
  vm.runInNewContext(expr);
  // ok: js-eval-of-request-data
  eval("1 + 1");
  // ok: js-eval-of-request-data
  JSON.parse(req.body.data);
}

async function sql(db, req, id, ids) {
  const userId = req.query.id;
  // ruleid: js-sql-built-from-strings
  await db.query("SELECT * FROM users WHERE id = " + userId);
  // ruleid: js-sql-built-from-strings
  await db.query(`DELETE FROM orders WHERE name = '${req.body.name}'`);
  // ok: js-sql-built-from-strings
  await db.query("SELECT * FROM users WHERE id = ?", [id]);
  // ok: js-sql-built-from-strings
  await db.query("SELECT COUNT(*) FROM users");
  // ok: js-sql-built-from-strings
  await db.raw(`DELETE FROM ${TABLE} WHERE id IN (${ids.map(() => "?").join(", ")})`, ids);
  // ok: js-sql-built-from-strings
  await db.query("SELECT * FROM users WHERE id = " + Number(req.query.id));
}

function tls(https) {
  // ruleid: js-tls-verification-disabled
  const agent = new https.Agent({ rejectUnauthorized: false });
  // ruleid: js-tls-verification-disabled
  process.env.NODE_TLS_REJECT_UNAUTHORIZED = "0";
  // ok: js-tls-verification-disabled
  const safe = new https.Agent({ rejectUnauthorized: true });
  return [agent, safe];
}

function reflect(app) {
  app.get("/hello", (req, res) => {
    // ruleid: js-express-reflected-request-data
    res.send("<h1>Hello " + req.query.name + "</h1>");
  });
  app.get("/safe", (req, res) => {
    // ok: js-express-reflected-request-data
    res.send("<h1>Hello " + escapeHtml(req.query.name) + "</h1>");
  });
  app.post("/missing", (req, res) => {
    res.writeHead(404, { "Content-Type": "text/plain;charset=UTF-8" });
    // ok: js-express-reflected-request-data
    res.end(`Could not find subscription ${req.body.subscription_id}`);
  });
  app.get("/badge.png", (req, res) => {
    res.set("Content-Type", "image/png");
    // ok: js-express-reflected-request-data
    res.send(renderPng(req.query.color));
  });
  app.get("/badge.svg", (req, res) => {
    res.set("Content-Type", "image/svg+xml");
    // ruleid: js-express-reflected-request-data
    res.send(`<svg><text>${req.query.label}</text></svg>`);
  });
  app.get("/favicon.ico", (req, res, cache) => {
    // ok: js-express-reflected-request-data
    res.end(cache.body);
  });
}

function tokens(token, key) {
  // ruleid: js-jwt-without-verification
  jwt.verify(token, key, { algorithms: ["HS256", "none"] });
  // ok: js-jwt-without-verification
  jwt.verify(token, key, { algorithms: ["RS256"] });
}

function onlyDecode(token) {
  // ruleid: js-jwt-without-verification
  return jwt.decode(token).sub;
}

function notJwt(zod, iconv, Schema, row, body) {
  // ok: js-jwt-without-verification
  const parsed = zod.z.decode(Schema, row);
  // ok: js-jwt-without-verification
  return [parsed, iconv.decode(body, "utf8")];
}

function decodeAfterVerify(token, key) {
  jwt.verify(token, key, { algorithms: ["RS256"] });
  // ok: js-jwt-without-verification
  return jwt.decode(token).sub;
}

async function prisma(prisma, req, id) {
  // ruleid: js-sql-built-from-strings
  await prisma.$queryRawUnsafe("SELECT * FROM users WHERE id = " + req.params.id);
  // ok: js-sql-built-from-strings
  await prisma.$queryRaw`SELECT * FROM users WHERE id = ${id}`;
}
