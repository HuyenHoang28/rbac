// Kiểm thử tự động T01–T24 (đề mục IV.1) trên MongoDB trong bộ nhớ: npm test
process.env.JWT_SECRET = "test-secret";
process.env.CORS_ORIGINS = "http://localhost:5500";
const { test, before, after } = require("node:test");
const assert = require("node:assert/strict");
const { MongoMemoryServer } = require("mongodb-memory-server");
const mongoose = require("mongoose");

let mongod, server, base;
const tok = {}; // super-admin, user-manager, auditor, member
const ids = {}; // id người dùng / vai trò
const PW = "Admin@2026";

async function call(method, path, { token, body, raw, headers } = {}) {
  const res = await fetch(base + path, {
    method,
    headers: { ...(body !== undefined || raw ? { "Content-Type": "application/json" } : {}), ...(token ? { Authorization: `Bearer ${token}` } : {}), ...headers },
    body: raw ?? (body !== undefined ? JSON.stringify(body) : undefined),
  });
  const text = await res.text();
  return { status: res.status, headers: res.headers, json: text ? JSON.parse(text) : null };
}
const login = async (email) => (await call("POST", "/auth/tokens", { body: { grantType: "password", email, password: PW } })).json.accessToken;

before(async () => {
  mongod = await MongoMemoryServer.create();
  await mongoose.connect(mongod.getUri("it4409_rbac"));
  await require("../seed").seed();
  server = require("../server").listen(0);
  base = `http://127.0.0.1:${server.address().port}/api/v1`;
  tok.admin = await login("gv.admin@example.com");
  tok.manager = await login("gv.manager@example.com");
  tok.auditor = await login("gv.auditor@example.com");
  tok.member = await login("gv.member@example.com");
  const users = (await call("GET", "/users?limit=100", { token: tok.admin })).json.data;
  for (const u of users) ids[u.email] = u.id;
  const roles = (await call("GET", "/roles?limit=100", { token: tok.admin })).json.data;
  for (const r of roles) ids[r.code] = r.id;
});
after(async () => { server?.close(); await mongoose.disconnect(); await mongod?.stop(); });

const err = (r, status, code) => { assert.equal(r.status, status); assert.equal(r.json.error.code, code); };

test("Bước 1: đăng nhập và /me", async () => {
  err(await call("POST", "/auth/tokens", { body: { grantType: "password", email: "gv.admin@example.com", password: "sai" } }), 401, "INVALID_CREDENTIALS");
  const a = await call("POST", "/auth/tokens", { body: { grantType: "password", email: "khong@co.vn", password: "sai" } });
  assert.equal(a.json.error.message, "Email hoặc mật khẩu không đúng.");
  const b = await call("POST", "/auth/tokens", { body: { grantType: "password", email: "gv.admin@example.com" } });
  err(b, 400, "VALIDATION_ERROR"); assert.ok(b.json.error.details.length);
  err(await call("GET", "/me"), 401, "UNAUTHENTICATED");
  err(await call("GET", "/me", { token: tok.admin.slice(0, -1) + (tok.admin.endsWith("a") ? "b" : "a") }), 401, "INVALID_TOKEN");
  const me = await call("GET", "/me", { token: tok.manager });
  assert.equal(me.status, 200); assert.ok(me.json.permissions.includes("users:create")); assert.equal(me.json.passwordHash, undefined);
  assert.deepEqual(me.json.permissions, [...me.json.permissions].sort());
});

test("T01 GET /users không token → 401", async () => err(await call("GET", "/users"), 401, "UNAUTHENTICATED"));
test("T02 member → 403", async () => err(await call("GET", "/users", { token: tok.member }), 403, "FORBIDDEN"));
test("T03 phân trang + sort", async () => {
  const r = await call("GET", "/users?page=2&limit=3&sort=fullName", { token: tok.auditor });
  assert.equal(r.status, 200);
  assert.equal(r.json.meta.page, 2); assert.equal(r.json.meta.limit, 3); assert.equal(r.json.data.length, 3);
  assert.equal(r.json.meta.totalItems, 9); assert.equal(r.json.meta.totalPages, 3);
});
test("T04 tìm kiếm + lọc", async () => {
  const r = await call("GET", "/users?q=gv&status=active", { token: tok.auditor });
  assert.equal(r.status, 200); assert.equal(r.json.data.length, 4);
  assert.ok(r.json.data.every((u) => /gv/i.test(u.fullName + u.email) && u.status === "active"));
  assert.equal((await call("GET", "/users?q=((", { token: tok.auditor })).status, 200); // ký tự regex đã được thoát
});
test("T05 limit=500 → 400", async () => {
  const r = await call("GET", "/users?limit=500", { token: tok.auditor });
  err(r, 400, "INVALID_QUERY_PARAMETER"); assert.equal(r.json.error.details[0].field, "limit");
  err(await call("GET", "/users?sort=passwordHash", { token: tok.auditor }), 400, "INVALID_QUERY_PARAMETER");
  err(await call("GET", "/users?q=a", { token: tok.auditor }), 400, "INVALID_QUERY_PARAMETER");
});

let newUserId;
test("T06 POST /users hợp lệ → 201 + Location", async () => {
  const r = await call("POST", "/users", { token: tok.manager, body: { email: "Le.Cuong@sis.hust.edu.vn", fullName: "Lê Văn Cường", phone: "+84901112233", password: "Init@2026" } });
  assert.equal(r.status, 201); newUserId = r.json.id;
  assert.equal(r.headers.get("location"), `/api/v1/users/${newUserId}`);
  assert.equal(r.json.passwordHash, undefined); assert.equal(r.json.email, "le.cuong@sis.hust.edu.vn");
  assert.deepEqual(r.json.roles.map((x) => x.code), ["member"]); // vai trò mặc định
});
test("T07 trùng email → 409", async () =>
  err(await call("POST", "/users", { token: tok.manager, body: { email: "le.cuong@sis.hust.edu.vn", fullName: "Trùng", password: "Init@2026" } }), 409, "EMAIL_ALREADY_EXISTS"));
test("T08 mật khẩu yếu → 400 WEAK_PASSWORD", async () => {
  const r = await call("POST", "/users", { token: tok.manager, body: { email: "yeu@sis.hust.edu.vn", fullName: "Yếu", password: "123" } });
  err(r, 400, "VALIDATION_ERROR"); assert.ok(r.json.error.details.some((d) => d.issue === "WEAK_PASSWORD"));
  const x = await call("POST", "/users", { token: tok.manager, body: { email: "x@sis.hust.edu.vn", fullName: "Xi Xi", password: "Init@2026", status: "active", isAdmin: true } });
  assert.deepEqual(x.json.error.details.map((d) => d.issue), ["FIELD_NOT_ALLOWED", "FIELD_NOT_ALLOWED"]);
});
test("T09 gán super-admin khi tạo → 403 PRIVILEGE_ESCALATION", async () =>
  err(await call("POST", "/users", { token: tok.manager, body: { email: "esc@sis.hust.edu.vn", fullName: "Esc", password: "Init@2026", roleIds: [ids["super-admin"]] } }), 403, "PRIVILEGE_ESCALATION"));
test("T10 PATCH một phần giữ nguyên trường khác", async () => {
  const r = await call("PATCH", `/users/${newUserId}`, { token: tok.manager, body: { phone: "+84911222333" } });
  assert.equal(r.status, 200); assert.equal(r.json.phone, "+84911222333"); assert.equal(r.json.fullName, "Lê Văn Cường");
});
test("T11 PATCH roles → 400 FIELD_NOT_ALLOWED", async () => {
  const r = await call("PATCH", `/users/${newUserId}`, { token: tok.manager, body: { roles: [ids["super-admin"]] } });
  err(r, 400, "VALIDATION_ERROR"); assert.equal(r.json.error.details[0].issue, "FIELD_NOT_ALLOWED");
});
test("T12 tự khóa → 403 SELF_ACTION_FORBIDDEN", async () =>
  err(await call("PATCH", `/users/${ids["gv.manager@example.com"]}`, { token: tok.manager, body: { status: "locked" } }), 403, "SELF_ACTION_FORBIDDEN"));
test("T13 PUT role idempotent", async () => {
  const p = `/users/${newUserId}/roles/${ids.auditor}`;
  assert.equal((await call("PUT", p, { token: tok.manager })).status, 204);
  assert.equal((await call("PUT", p, { token: tok.manager })).status, 204);
  const roles = (await call("GET", `/users/${newUserId}/roles`, { token: tok.manager })).json.data;
  assert.equal(roles.filter((r) => r.code === "auditor").length, 1);
});
test("T14 gán super-admin → 403", async () =>
  err(await call("PUT", `/users/${newUserId}/roles/${ids["super-admin"]}`, { token: tok.manager }), 403, "PRIVILEGE_ESCALATION"));
test("T15 gỡ vai trò có hiệu lực ngay (BR-07)", async () => {
  const victim = "gv.manager@example.com";
  assert.equal((await call("GET", "/users", { token: tok.manager })).status, 200);
  assert.equal((await call("DELETE", `/users/${ids[victim]}/roles/${ids["user-manager"]}`, { token: tok.admin })).status, 204);
  err(await call("GET", "/users", { token: tok.manager }), 403, "FORBIDDEN"); // cùng token cũ
  await call("PUT", `/users/${ids[victim]}/roles/${ids["user-manager"]}`, { token: tok.admin }); // khôi phục
  assert.equal((await call("GET", "/users", { token: tok.manager })).status, 200);
});
test("T16 manager xóa → 403", async () => err(await call("DELETE", `/users/${newUserId}`, { token: tok.manager }), 403, "FORBIDDEN"));
test("T17 xóa mềm", async () => {
  assert.equal((await call("DELETE", `/users/${newUserId}`, { token: tok.admin })).status, 204);
  err(await call("GET", `/users/${newUserId}`, { token: tok.admin }), 404, "USER_NOT_FOUND");
  err(await call("POST", "/auth/tokens", { body: { grantType: "password", email: "le.cuong@sis.hust.edu.vn", password: "Init@2026" } }), 401, "INVALID_CREDENTIALS");
  // BR-01: email đã xóa mềm vẫn bị coi là trùng
  err(await call("POST", "/users", { token: tok.admin, body: { email: "le.cuong@sis.hust.edu.vn", fullName: "Lại", password: "Init@2026" } }), 409, "EMAIL_ALREADY_EXISTS");
});
test("T18 GET /users/abc → 404", async () => err(await call("GET", "/users/abc", { token: tok.admin }), 404, "USER_NOT_FOUND"));
test("T19 mã vai trò trùng → 409", async () =>
  err(await call("POST", "/roles", { token: tok.admin, body: { code: "super-admin", name: "Trùng", permissions: [] } }), 409, "ROLE_CODE_EXISTS"));
test("T20 đổi quyền vai trò hệ thống → 409", async () =>
  err(await call("PUT", `/roles/${ids.member}/permissions`, { token: tok.admin, body: { permissions: ["users:read"] } }), 409, "SYSTEM_ROLE_PROTECTED"));
test("T21 xóa vai trò đang dùng → 409", async () =>
  err(await call("DELETE", `/roles/${ids["tro-giang"]}`, { token: tok.admin }), 409, "ROLE_IN_USE"));
test("T22 quyền không tồn tại → 400", async () =>
  err(await call("PUT", `/roles/${ids["tro-giang"]}/permissions`, { token: tok.admin, body: { permissions: ["users:fly"] } }), 400, "PERMISSION_NOT_FOUND"));
test("T23 header X-User-Role bị bỏ qua (BR-09)", async () =>
  err(await call("GET", "/users", { token: tok.member, headers: { "X-User-Role": "admin" } }), 403, "FORBIDDEN"));
test("T24 JSON hỏng → 400 MALFORMED_JSON", async () =>
  err(await call("POST", "/users", { token: tok.manager, raw: '{"email": ' }), 400, "MALFORMED_JSON"));

test("Quy tắc bổ sung: BR-03/04/05/06, vai trò tự tạo, 404 JSON, ETag", async () => {
  const root = ids["gv.admin@example.com"];
  err(await call("DELETE", `/users/${root}`, { token: tok.admin }), 403, "SELF_ACTION_FORBIDDEN");
  err(await call("DELETE", `/users/${root}/roles/${ids["super-admin"]}`, { token: tok.admin }), 403, "SELF_ACTION_FORBIDDEN");
  // BR-04 + BR-08: khóa 1 trong 2 super-admin được; khóa nốt người cuối → 409
  const other = ids["huyen.hth235346@sis.hust.edu.vn"];
  assert.equal((await call("PATCH", `/users/${other}`, { token: tok.admin, body: { status: "locked" } })).status, 200);
  err(await call("POST", "/auth/tokens", { body: { grantType: "password", email: "huyen.hth235346@sis.hust.edu.vn", password: PW } }), 403, "ACCOUNT_LOCKED");
  err(await call("PATCH", `/users/${root}`, { token: tok.manager, body: { status: "locked" } }), 409, "LAST_SUPER_ADMIN");
  err(await call("DELETE", `/users/${root}/roles/${ids["super-admin"]}`, { token: tok.manager }), 403, "PRIVILEGE_ESCALATION");
  assert.equal((await call("PATCH", `/users/${other}`, { token: tok.admin, body: { status: "active" } })).status, 200);
  // BR-05: xóa vai trò hệ thống
  err(await call("DELETE", `/roles/${ids.member}`, { token: tok.admin }), 409, "SYSTEM_ROLE_PROTECTED");
  // Vòng đời vai trò tự tạo
  const c = await call("POST", "/roles", { token: tok.admin, body: { code: "kiem-thu", name: "Kiểm thử", permissions: ["users:read"] } });
  assert.equal(c.status, 201); assert.equal(c.headers.get("location"), `/api/v1/roles/${c.json.id}`);
  const put = await call("PUT", `/roles/${c.json.id}/permissions`, { token: tok.admin, body: { permissions: ["users:read", "roles:read"] } });
  assert.equal(put.status, 200); assert.equal(put.json.permissions.length, 2);
  err(await call("PATCH", `/roles/${c.json.id}`, { token: tok.admin, body: { code: "doi-ma" } }), 400, "VALIDATION_ERROR");
  err(await call("PUT", `/roles/${c.json.id}/permissions`, { token: tok.manager, body: { permissions: ["users:delete"] } }), 403, "FORBIDDEN"); // manager không có roles:update
  assert.equal((await call("DELETE", `/roles/${c.json.id}`, { token: tok.admin })).status, 204);
  // 404 JSON
  err(await call("GET", "/khong-co", { token: tok.admin }), 404, "ENDPOINT_NOT_FOUND");
  // ETag / 304
  const p1 = await call("GET", "/permissions", { token: tok.auditor });
  const etag = p1.headers.get("etag"); assert.ok(etag);
  // dùng http thuần: fetch tự thêm Cache-Control: no-cache khi có If-None-Match nên Express không trả 304
  const status304 = await new Promise((resolve, reject) =>
    require("node:http").get(base + "/permissions", { headers: { Authorization: `Bearer ${tok.auditor}`, "If-None-Match": etag } }, (r) => { r.resume(); resolve(r.statusCode); }).on("error", reject));
  assert.equal(status304, 304);
  // CORS: origin lạ không được phép, origin cho phép được echo
  const bad = await fetch(base + "/users", { method: "OPTIONS", headers: { Origin: "https://example.com", "Access-Control-Request-Method": "GET" } });
  assert.equal(bad.headers.get("access-control-allow-origin"), null);
  const good = await fetch(base + "/users", { method: "OPTIONS", headers: { Origin: "http://localhost:5500", "Access-Control-Request-Method": "PATCH" } });
  assert.equal(good.headers.get("access-control-allow-origin"), "http://localhost:5500");
});
