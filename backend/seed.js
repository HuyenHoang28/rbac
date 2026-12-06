require("dotenv").config();
const mongoose = require("mongoose");
const bcrypt = require("bcryptjs");
const Permission = require("./models/Permission");
const Role = require("./models/Role");
const User = require("./models/User");

const PERMISSIONS = [
  ["users:read", "Xem danh sách và chi tiết người dùng"],
  ["users:create", "Tạo người dùng"],
  ["users:update", "Sửa thông tin, khóa/mở khóa người dùng"],
  ["users:delete", "Xóa người dùng"],
  ["roles:read", "Xem vai trò và quyền của vai trò"],
  ["roles:create", "Tạo vai trò"],
  ["roles:update", "Sửa vai trò, thay bộ quyền của vai trò"],
  ["roles:delete", "Xóa vai trò"],
  ["roles:assign", "Gán / gỡ vai trò cho người dùng"],
  ["permissions:read", "Xem danh mục quyền"],
].map(([code, description]) => ({ code, resource: code.split(":")[0], action: code.split(":")[1], description }));

const ALL = PERMISSIONS.map((p) => p.code);

// Ma trận quyền theo mục II.1.5 của đề
const ROLES = [
  { code: "super-admin", name: "Quản trị viên tối cao", isSystem: true, permissions: ALL },
  {
    code: "user-manager", name: "Quản lý người dùng", isSystem: true,
    permissions: ["users:read", "users:create", "users:update", "roles:read", "roles:assign", "permissions:read"],
  },
  { code: "auditor", name: "Kiểm toán viên", isSystem: true, permissions: ["users:read", "roles:read", "permissions:read"] },
  { code: "member", name: "Thành viên", isSystem: true, permissions: [] },
  // Vai trò tự tạo (không phải hệ thống) theo yêu cầu "Dữ liệu tối thiểu"
  { code: "tro-giang", name: "Trợ giảng", description: "Hỗ trợ xem danh sách người dùng", isSystem: false, permissions: ["users:read", "roles:read"] },
];

// ⚠ THAY bằng dữ liệu THẬT của bạn trước khi chạy seed để nộp bài (mục 1.11 của đề):
//   - dòng đầu: chính bạn, super-admin (đúng họ tên, email sinh viên)
//   - thành viên nhóm BTL: ít nhất 1 user-manager, 1 auditor
//   - các bạn xung quanh: member; ít nhất 1 người mang vai trò tự tạo
const DEFAULT_PASSWORD = process.env.SEED_PASSWORD || "Admin@2026";
const USERS = [
  { email: "huyen.hth235346@sis.hust.edu.vn", fullName: "Hoàng Thị Hà Huyền", phone: null, roles: ["super-admin"] },
  { email: "20220001@sis.hust.edu.vn", fullName: "Thành Viên Nhóm A", phone: null, roles: ["user-manager"] },
  { email: "20220002@sis.hust.edu.vn", fullName: "Thành Viên Nhóm B", phone: null, roles: ["auditor"] },
  { email: "20220003@sis.hust.edu.vn", fullName: "Bạn Ngồi Cạnh 1", phone: null, roles: ["member"] },
  { email: "20220004@sis.hust.edu.vn", fullName: "Bạn Ngồi Cạnh 2", phone: null, roles: ["member", "tro-giang"] },
  // 4 tài khoản cho giảng viên kiểm tra (mục 1.2 của mẫu báo cáo) — đổi mật khẩu qua SEED_PASSWORD
  { email: "gv.admin@example.com", fullName: "GV Admin", roles: ["super-admin"] },
  { email: "gv.manager@example.com", fullName: "GV Manager", roles: ["user-manager"] },
  { email: "gv.auditor@example.com", fullName: "GV Auditor", roles: ["auditor"] },
  { email: "gv.member@example.com", fullName: "GV Member", roles: ["member"] },
];

async function seed() {
  await Promise.all([Permission.deleteMany({}), Role.deleteMany({}), User.deleteMany({})]);
  await Promise.all([Permission.init(), Role.init(), User.init()]); // tạo unique index

  await Permission.insertMany(PERMISSIONS);
  const roles = await Role.insertMany(ROLES);
  const roleId = Object.fromEntries(roles.map((r) => [r.code, r._id]));

  const passwordHash = await bcrypt.hash(DEFAULT_PASSWORD, 10);
  for (const u of USERS) {
    await User.create({
      email: u.email, fullName: u.fullName, phone: u.phone ?? null, passwordHash,
      roles: u.roles.map((code) => roleId[code]),
    });
  }
  console.log(`Đã tạo ${PERMISSIONS.length} quyền, ${roles.length} vai trò, ${USERS.length} người dùng.`);
}

module.exports = { seed };

if (require.main === module) {
  (async () => {
    await mongoose.connect(process.env.MONGODB_URI);
    await seed(); // xóa dữ liệu cũ của 3 collection rồi tạo lại
    await mongoose.disconnect();
  })().catch((err) => { console.error(err); process.exit(1); });
}
