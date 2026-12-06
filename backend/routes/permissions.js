const express = require("express");
const Permission = require("../models/Permission");
const { authenticate, requirePermission } = require("../middleware/auth");
const { fail, detail, permissionView } = require("../utils/http");

const router = express.Router();

// P1: GET /permissions?resource=users
// Express tự sinh ETag cho res.json -> gửi If-None-Match sẽ nhận 304 Not Modified
router.get("/", authenticate, requirePermission("permissions:read"), async (req, res) => {
  const { resource } = req.query;
  if (resource !== undefined && (typeof resource !== "string" || !resource.trim()))
    return fail(res, 400, "INVALID_QUERY_PARAMETER", "Tham số truy vấn không hợp lệ.", [detail("resource", "INVALID_VALUE", "resource phải là chuỗi không rỗng.")]);
  const items = await Permission.find(resource ? { resource: resource.trim() } : {}).sort({ resource: 1, code: 1 });
  res.set("Cache-Control", "private, no-cache");
  res.json({ data: items.map(permissionView), meta: { totalItems: items.length } });
});

module.exports = router;
