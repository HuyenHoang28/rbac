const express = require("express");
const Role = require("../models/Role");
const User = require("../models/User");
const Permission = require("../models/Permission");
const { authenticate, requirePermission } = require("../middleware/auth");
const { loadRole } = require("../middleware/loaders");
const { missingPermissions } = require("../utils/rbac");
const {
  fail, detail, notAllowedFields, parsePaging, parseSort, escapeRegex, pageMeta, roleView, userView, permissionView,
} = require("../utils/http");

const router = express.Router();
router.use(authenticate);

// Số người dùng (chưa bị xóa) đang mang vai trò
const countUsers = (roleId) => User.countDocuments({ roles: roleId, status: { $ne: "deleted" } });

// Kiểm tra mảng mã quyền: đúng kiểu và tồn tại trong danh mục
async function checkPermissionList(perms) {
  if (!Array.isArray(perms) || !perms.every((p) => typeof p === "string"))
    return { status: 400, code: "VALIDATION_ERROR", message: "Dữ liệu đầu vào không hợp lệ.", details: [detail("permissions", "INVALID_TYPE", "permissions phải là mảng mã quyền.")] };
  const known = new Set((await Permission.find({ code: { $in: perms } })).map((p) => p.code));
  const unknown = [...new Set(perms)].filter((p) => !known.has(p));
  if (unknown.length)
    return {
      status: 400, code: "PERMISSION_NOT_FOUND", message: "Có quyền không tồn tại trong danh mục.",
      details: unknown.map((p) => detail("permissions", "NOT_FOUND", `Quyền '${p}' không tồn tại.`)),
    };
  return null;
}

const schemaDetails = (err) =>
  Object.values(err.errors || {}).map((e) => detail(e.path, e.kind === "required" ? "REQUIRED" : "INVALID_VALUE", e.message));

async function validateDoc(doc) {
  try {
    await doc.validate();
    return [];
  } catch (err) {
    return schemaDetails(err);
  }
}

const escalation = (res, missing) =>
  fail(res, 403, "PRIVILEGE_ESCALATION", `Bạn không thể cấp/thu hồi quyền mà bạn không có: ${missing.join(", ")}.`);

// ---- R1: GET /roles ----
router.get("/", requirePermission("roles:read"), async (req, res) => {
  const q = req.query;
  const details = [];
  const { page, limit } = parsePaging(q, details);
  const sort = parseSort(q.sort || "name", ["name", "code", "createdAt"], details);
  if (q.q !== undefined && typeof q.q !== "string") details.push(detail("q", "INVALID_VALUE", "q phải là chuỗi."));
  if (details.length) return fail(res, 400, "INVALID_QUERY_PARAMETER", "Tham số truy vấn không hợp lệ.", details);

  const filter = {};
  if (q.q && q.q.trim()) {
    const re = { $regex: escapeRegex(q.q.trim()), $options: "i" };
    filter.$or = [{ name: re }, { code: re }];
  }
  const [items, totalItems] = await Promise.all([
    Role.find(filter).sort({ ...sort, _id: 1 }).skip((page - 1) * limit).limit(limit),
    Role.countDocuments(filter),
  ]);
  const counts = await Promise.all(items.map((r) => countUsers(r._id)));
  res.json({ data: items.map((r, i) => roleView(r, counts[i])), meta: pageMeta(page, limit, totalItems) });
});

// ---- R2: POST /roles ----
router.post("/", requirePermission("roles:create"), async (req, res) => {
  const body = req.body || {};
  const details = notAllowedFields(body, ["code", "name", "description", "permissions"]);
  if (body.description !== undefined && body.description !== null && typeof body.description !== "string")
    details.push(detail("description", "INVALID_TYPE", "description phải là chuỗi."));
  const perms = body.permissions ?? [];
  const draft = new Role({ code: body.code, name: body.name, description: body.description ?? null });
  details.push(...(await validateDoc(draft)));
  if (details.length) return fail(res, 400, "VALIDATION_ERROR", "Dữ liệu đầu vào không hợp lệ.", details);

  const bad = await checkPermissionList(perms);
  if (bad) return fail(res, bad.status, bad.code, bad.message, bad.details);

  const missing = missingPermissions(perms, req.permissions); // chỉ cấp quyền mình có (BR-02)
  if (missing.length) return escalation(res, missing);

  if (await Role.exists({ code: draft.code })) return fail(res, 409, "ROLE_CODE_EXISTS", "Mã vai trò đã tồn tại.");

  const role = await Role.create({ code: body.code, name: body.name, description: body.description ?? null, permissions: [...new Set(perms)] });
  res.status(201).location(`${req.baseUrl}/${role._id}`).json(roleView(role, 0));
});

// ---- R3: GET /roles/:roleId ----
router.get("/:roleId", requirePermission("roles:read"), loadRole, async (req, res) => {
  res.json(roleView(req.role, await countUsers(req.role._id)));
});

// ---- R4: PATCH /roles/:roleId ----
router.patch("/:roleId", requirePermission("roles:update"), loadRole, async (req, res) => {
  const body = req.body || {};
  const details = notAllowedFields(body, ["name", "description"]);
  if (!details.length && !Object.keys(body).length) details.push(detail("body", "EMPTY", "Cần gửi ít nhất một trường để cập nhật."));
  if ("name" in body && typeof body.name !== "string") details.push(detail("name", "INVALID_TYPE", "name phải là chuỗi."));
  if ("description" in body && body.description !== null && typeof body.description !== "string")
    details.push(detail("description", "INVALID_TYPE", "description phải là chuỗi hoặc null."));
  if (details.length) return fail(res, 400, "VALIDATION_ERROR", "Dữ liệu đầu vào không hợp lệ.", details);

  for (const k of ["name", "description"]) if (k in body) req.role[k] = body[k];
  await req.role.save();
  res.json(roleView(req.role, await countUsers(req.role._id)));
});

// ---- R5: DELETE /roles/:roleId ----
router.delete("/:roleId", requirePermission("roles:delete"), loadRole, async (req, res) => {
  if (req.role.isSystem) return fail(res, 409, "SYSTEM_ROLE_PROTECTED", "Không thể xóa vai trò hệ thống.");
  if ((await countUsers(req.role._id)) > 0) return fail(res, 409, "ROLE_IN_USE", "Vai trò đang được gán cho người dùng, không thể xóa.");
  await req.role.deleteOne();
  // Dọn tham chiếu mồ côi ở các tài khoản đã xóa mềm
  await User.updateMany({ roles: req.role._id }, { $pull: { roles: req.role._id } });
  res.status(204).end();
});

// ---- RP1: GET /roles/:roleId/permissions ----
router.get("/:roleId/permissions", requirePermission("roles:read"), loadRole, async (req, res) => {
  const items = await Permission.find({ code: { $in: req.role.permissions } }).sort({ resource: 1, code: 1 });
  res.json({ data: items.map(permissionView), meta: { totalItems: items.length } });
});

// ---- RP2: PUT /roles/:roleId/permissions ----
router.put("/:roleId/permissions", requirePermission("roles:update"), loadRole, async (req, res) => {
  const body = req.body || {};
  const extra = notAllowedFields(body, ["permissions"]);
  if (extra.length) return fail(res, 400, "VALIDATION_ERROR", "Dữ liệu đầu vào không hợp lệ.", extra);
  const bad = await checkPermissionList(body.permissions);
  if (bad) return fail(res, bad.status, bad.code, bad.message, bad.details);

  if (req.role.isSystem) return fail(res, 409, "SYSTEM_ROLE_PROTECTED", "Không thể đổi bộ quyền của vai trò hệ thống.");

  // Chống leo thang trên phần THAY ĐỔI: quyền thêm vào và quyền bị bớt đi (BR-02)
  const next = new Set(body.permissions);
  const prev = new Set(req.role.permissions);
  const changed = [...next].filter((p) => !prev.has(p)).concat([...prev].filter((p) => !next.has(p)));
  const missing = missingPermissions(changed, req.permissions);
  if (missing.length) return escalation(res, missing);

  req.role.permissions = [...next];
  await req.role.save();
  res.json(roleView(req.role, await countUsers(req.role._id)));
});

// ---- Mở rộng: người dùng đang mang vai trò ----
router.get("/:roleId/users", requirePermission("roles:read", "users:read"), loadRole, async (req, res) => {
  const details = [];
  const { page, limit } = parsePaging(req.query, details);
  if (details.length) return fail(res, 400, "INVALID_QUERY_PARAMETER", "Tham số truy vấn không hợp lệ.", details);
  const filter = { roles: req.role._id, status: { $ne: "deleted" } };
  const [items, totalItems] = await Promise.all([
    User.find(filter).sort({ fullName: 1, _id: 1 }).skip((page - 1) * limit).limit(limit).populate("roles"),
    User.countDocuments(filter),
  ]);
  res.json({ data: items.map(userView), meta: pageMeta(page, limit, totalItems) });
});

module.exports = router;
