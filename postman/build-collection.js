// Sinh file Postman collection (T01–T24) từ định nghĩa gọn bên dưới: node postman/build-collection.js
const fs = require("fs");
const path = require("path");

const TOKENS = { admin: "tokenAdmin", manager: "tokenManager", auditor: "tokenAuditor", member: "tokenMember" };

function req(name, method, url, { token, body, raw, headers = [], tests = [], pre = [] } = {}) {
  const header = [...headers];
  if (body !== undefined || raw !== undefined) header.push({ key: "Content-Type", value: "application/json" });
  const item = {
    name,
    event: [{ listen: "test", script: { type: "text/javascript", exec: tests } }],
    request: {
      method,
      header,
      url: { raw: `{{baseUrl}}${url}`, host: ["{{baseUrl}}"], path: url.split("?")[0].split("/").filter(Boolean), query: url.includes("?") ? url.split("?")[1].split("&").map((kv) => ({ key: kv.split("=")[0], value: kv.split("=").slice(1).join("=") })) : undefined },
    },
  };
  if (pre.length) item.event.unshift({ listen: "prerequest", script: { type: "text/javascript", exec: pre } });
  if (token) item.request.auth = { type: "bearer", bearer: [{ key: "token", value: `{{${TOKENS[token]}}}`, type: "string" }] };
  else item.request.auth = { type: "noauth" };
  if (body !== undefined) item.request.body = { mode: "raw", raw: JSON.stringify(body, null, 2), options: { raw: { language: "json" } } };
  if (raw !== undefined) item.request.body = { mode: "raw", raw, options: { raw: { language: "json" } } };
  return item;
}

const status = (code) => `pm.test("Status ${code}", () => pm.response.to.have.status(${code}));`;
const errCode = (code) => `pm.test("error.code = ${code}", () => pm.expect(pm.response.json().error.code).to.eql("${code}"));`;
const expectErr = (st, code, extra = []) => [status(st), errCode(code), ...extra];
const saveTokenTests = (key) => [status(200), `pm.collectionVariables.set("${key}", pm.response.json().accessToken);`];
const login = (name, emailVar, key) =>
  req(name, "POST", "/auth/tokens", { body: { grantType: "password", email: `{{${emailVar}}}`, password: "{{password}}" }, tests: saveTokenTests(key) });

const setup = [
  login("Đăng nhập super-admin", "emailAdmin", "tokenAdmin"),
  login("Đăng nhập user-manager", "emailManager", "tokenManager"),
  login("Đăng nhập auditor", "emailAuditor", "tokenAuditor"),
  login("Đăng nhập member", "emailMember", "tokenMember"),
  req("Lấy id người dùng", "GET", "/users?limit=100", {
    token: "admin",
    tests: [
      status(200),
      "const users = pm.response.json().data;",
      "const idOf = (e) => users.find((u) => u.email === pm.collectionVariables.get(e)).id;",
      'pm.collectionVariables.set("idManager", idOf("emailManager"));',
      'pm.collectionVariables.set("idMember", idOf("emailMember"));',
      'pm.collectionVariables.set("idAuditorUser", idOf("emailAuditor"));',
    ],
  }),
  req("Lấy id vai trò", "GET", "/roles?limit=100", {
    token: "admin",
    tests: [
      status(200),
      "const roles = pm.response.json().data;",
      'const idOf = (c) => roles.find((r) => r.code === c).id;',
      'pm.collectionVariables.set("roleSuperAdmin", idOf("super-admin"));',
      'pm.collectionVariables.set("roleUserManager", idOf("user-manager"));',
      'pm.collectionVariables.set("roleAuditor", idOf("auditor"));',
      'pm.collectionVariables.set("roleMember", idOf("member"));',
      'pm.collectionVariables.set("roleCustom", idOf("tro-giang"));',
    ],
  }),
];

const tests = [
  req("T01 GET /users không token → 401", "GET", "/users", { tests: expectErr(401, "UNAUTHENTICATED") }),
  req("T02 GET /users (member) → 403", "GET", "/users", { token: "member", tests: expectErr(403, "FORBIDDEN") }),
  req("T03 GET /users?page=2&limit=3&sort=fullName (auditor) → 200", "GET", "/users?page=2&limit=3&sort=fullName", {
    token: "auditor",
    tests: [status(200), 'const m = pm.response.json().meta;', 'pm.test("meta đúng", () => { pm.expect(m.page).to.eql(2); pm.expect(m.limit).to.eql(3); pm.expect(pm.response.json().data.length).to.be.at.most(3); });'],
  }),
  req("T04 GET /users?q=nguyen&status=active (auditor) → 200", "GET", "/users?q=nguyen&status=active", {
    token: "auditor",
    tests: [status(200), 'pm.test("chỉ bản ghi khớp", () => pm.response.json().data.forEach((u) => { pm.expect((u.fullName + u.email).toLowerCase()).to.include("nguyen"); pm.expect(u.status).to.eql("active"); }));'],
  }),
  req("T05 GET /users?limit=500 (auditor) → 400", "GET", "/users?limit=500", { token: "auditor", tests: expectErr(400, "INVALID_QUERY_PARAMETER") }),
  req("T06 POST /users hợp lệ (user-manager) → 201", "POST", "/users", {
    token: "manager",
    pre: ['pm.collectionVariables.set("newEmail", "t06." + Date.now() + "@sis.hust.edu.vn");'],
    body: { email: "{{newEmail}}", fullName: "Lê Văn Cường", phone: "+84901112233", password: "Init@2026" },
    tests: [
      status(201),
      'pm.test("có Location", () => pm.expect(pm.response.headers.get("Location")).to.include("/users/"));',
      'pm.test("không có passwordHash", () => pm.expect(pm.response.json()).to.not.have.property("passwordHash"));',
      'pm.collectionVariables.set("newUserId", pm.response.json().id);',
    ],
  }),
  req("T07 POST /users trùng email → 409", "POST", "/users", {
    token: "manager", body: { email: "{{newEmail}}", fullName: "Trùng Email", password: "Init@2026" }, tests: expectErr(409, "EMAIL_ALREADY_EXISTS"),
  }),
  req("T08 POST /users mật khẩu 123 → 400 WEAK_PASSWORD", "POST", "/users", {
    token: "manager", body: { email: "weak@sis.hust.edu.vn", fullName: "Mật Khẩu Yếu", password: "123" },
    tests: expectErr(400, "VALIDATION_ERROR", ['pm.test("issue WEAK_PASSWORD", () => pm.expect(pm.response.json().error.details.map((d) => d.issue)).to.include("WEAK_PASSWORD"));']),
  }),
  req("T09 POST /users roleIds=[super-admin] → 403", "POST", "/users", {
    token: "manager", body: { email: "esc@sis.hust.edu.vn", fullName: "Leo Thang", password: "Init@2026", roleIds: ["{{roleSuperAdmin}}"] }, tests: expectErr(403, "PRIVILEGE_ESCALATION"),
  }),
  req("T10 PATCH /users/:id { phone } → 200", "PATCH", "/users/{{newUserId}}", {
    token: "manager", body: { phone: "+84911222333" },
    tests: [status(200), 'pm.test("phone đổi, họ tên giữ nguyên", () => { const u = pm.response.json(); pm.expect(u.phone).to.eql("+84911222333"); pm.expect(u.fullName).to.eql("Lê Văn Cường"); });'],
  }),
  req("T11 PATCH /users/:id { roles } → 400 FIELD_NOT_ALLOWED", "PATCH", "/users/{{newUserId}}", {
    token: "manager", body: { roles: ["{{roleSuperAdmin}}"] },
    tests: [status(400), 'pm.test("issue FIELD_NOT_ALLOWED", () => pm.expect(pm.response.json().error.details[0].issue).to.eql("FIELD_NOT_ALLOWED"));'],
  }),
  req("T12 PATCH chính mình { status: locked } → 403", "PATCH", "/users/{{idManager}}", {
    token: "manager", body: { status: "locked" }, tests: expectErr(403, "SELF_ACTION_FORBIDDEN"),
  }),
  req("T13a PUT /users/:id/roles/<auditor> lần 1 → 204", "PUT", "/users/{{newUserId}}/roles/{{roleAuditor}}", { token: "manager", tests: [status(204)] }),
  req("T13b PUT /users/:id/roles/<auditor> lần 2 → 204, không trùng", "PUT", "/users/{{newUserId}}/roles/{{roleAuditor}}", {
    token: "manager", tests: [status(204)],
  }),
  req("T13c GET /users/:id/roles → auditor chỉ xuất hiện 1 lần", "GET", "/users/{{newUserId}}/roles", {
    token: "manager",
    tests: [status(200), 'pm.test("không trùng", () => pm.expect(pm.response.json().data.filter((r) => r.code === "auditor").length).to.eql(1));'],
  }),
  req("T14 PUT /users/:id/roles/<super-admin> → 403", "PUT", "/users/{{newUserId}}/roles/{{roleSuperAdmin}}", { token: "manager", tests: expectErr(403, "PRIVILEGE_ESCALATION") }),
  req("T15a (admin) gỡ user-manager của A → 204", "DELETE", "/users/{{idManager}}/roles/{{roleUserManager}}", { token: "admin", tests: [status(204)] }),
  req("T15b A gọi GET /users bằng token cũ → 403 ngay", "GET", "/users", { token: "manager", tests: expectErr(403, "FORBIDDEN") }),
  req("T15c (admin) trả lại vai trò user-manager cho A", "PUT", "/users/{{idManager}}/roles/{{roleUserManager}}", { token: "admin", tests: [status(204)] }),
  req("T16 DELETE /users/:id (user-manager) → 403", "DELETE", "/users/{{newUserId}}", { token: "manager", tests: expectErr(403, "FORBIDDEN") }),
  req("T17a DELETE /users/:id (super-admin) → 204", "DELETE", "/users/{{newUserId}}", { token: "admin", tests: [status(204)] }),
  req("T17b GET /users/:id sau khi xóa → 404", "GET", "/users/{{newUserId}}", { token: "admin", tests: expectErr(404, "USER_NOT_FOUND") }),
  req("T17c Đăng nhập tài khoản đã xóa → 401", "POST", "/auth/tokens", {
    body: { grantType: "password", email: "{{newEmail}}", password: "Init@2026" }, tests: expectErr(401, "INVALID_CREDENTIALS"),
  }),
  req("T18 GET /users/abc → 404 (không phải 500)", "GET", "/users/abc", { token: "admin", tests: expectErr(404, "USER_NOT_FOUND") }),
  req("T19 POST /roles mã trùng → 409", "POST", "/roles", {
    token: "admin", body: { code: "super-admin", name: "Trùng mã", permissions: [] }, tests: expectErr(409, "ROLE_CODE_EXISTS"),
  }),
  req("T20 PUT /roles/<member>/permissions → 409", "PUT", "/roles/{{roleMember}}/permissions", {
    token: "admin", body: { permissions: ["users:read"] }, tests: expectErr(409, "SYSTEM_ROLE_PROTECTED"),
  }),
  req("T21 DELETE /roles/<đang dùng> → 409", "DELETE", "/roles/{{roleCustom}}", { token: "admin", tests: expectErr(409, "ROLE_IN_USE") }),
  req("T22 PUT /roles/:id/permissions có users:fly → 400", "PUT", "/roles/{{roleCustom}}/permissions", {
    token: "admin", body: { permissions: ["users:fly"] }, tests: expectErr(400, "PERMISSION_NOT_FOUND"),
  }),
  req("T23 header X-User-Role: admin với token member → 403", "GET", "/users", {
    token: "member", headers: [{ key: "X-User-Role", value: "admin" }], tests: expectErr(403, "FORBIDDEN"),
  }),
  req("T24 POST /users JSON hỏng → 400 MALFORMED_JSON", "POST", "/users", { token: "manager", raw: '{"email": ', tests: expectErr(400, "MALFORMED_JSON") }),
];

const collection = {
  info: {
    name: "IT4409 Ex3 – RBAC (T01–T24)",
    schema: "https://schema.getpostman.com/json/collection/v2.1.0/collection.json",
    description: "Chạy toàn bộ collection theo thứ tự (Runner). Đổi biến baseUrl và các email/mật khẩu cho khớp môi trường cần kiểm thử.",
  },
  item: [{ name: "Chuẩn bị (đăng nhập 4 vai trò, lấy id)", item: setup }, { name: "Test cases T01–T24", item: tests }],
  variable: [
    { key: "baseUrl", value: "http://localhost:3001/api/v1" },
    { key: "password", value: "Admin@2026" },
    { key: "emailAdmin", value: "gv.admin@example.com" },
    { key: "emailManager", value: "gv.manager@example.com" },
    { key: "emailAuditor", value: "gv.auditor@example.com" },
    { key: "emailMember", value: "gv.member@example.com" },
  ],
};

fs.writeFileSync(path.join(__dirname, "rbac.postman_collection.json"), JSON.stringify(collection, null, 2) + "\n");
console.log(`Đã ghi postman/rbac.postman_collection.json (${tests.length} request test).`);
