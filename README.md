# IT4409 – Ex3: Fullstack RBAC (quản lý người dùng và phân quyền)

Backend Node.js/Express/MongoDB (JWT + RBAC) và Frontend React (CDN) một file `index.html`.

```
backend/    API: models, middleware, routes, utils, seed.js, tests/
frontend/   index.html (React + Axios qua CDN)
postman/    Postman collection T01–T24 (rbac.postman_collection.json) và script sinh ra nó
```

## Chạy ở máy local

1. `cd backend && npm install`
2. Sao chép `.env.example` thành `.env`, điền `MONGODB_URI`, `JWT_SECRET`, `CORS_ORIGINS`.
3. **Sửa dữ liệu thật** (họ tên, MSSV, email, thành viên nhóm…) trong mảng `USERS` ở `backend/seed.js`, rồi `npm run seed`
   (xóa dữ liệu cũ của 3 collection rồi tạo lại). Mật khẩu mặc định của mọi tài khoản mẫu: `SEED_PASSWORD` hoặc `Admin@2026`.
4. `npm start` → `http://localhost:3001/api/v1`
5. Mở `frontend/index.html` bằng VS Code Live Server (`http://127.0.0.1:5500`), không mở bằng `file://`.
   Đổi `API_BASE` đầu script nếu Backend chạy ở nơi khác (đây là chỗ duy nhất cần sửa).

Không có MongoDB? `npm run dev:mem` chạy Backend với MongoDB trong bộ nhớ đã seed sẵn (chỉ để thử).

## Kiểm thử

- `cd backend && npm test`: kiểm thử tự động T01–T24 và các quy tắc BR-01..BR-09 (MongoDB trong bộ nhớ).
- Postman: import `postman/rbac.postman_collection.json`, chạy cả collection theo thứ tự. Chỉnh biến `baseUrl`, email, mật khẩu cho khớp
  môi trường (mặc định khớp dữ liệu seed). Sinh lại bằng `node postman/build-collection.js`.

## Thiết kế chính

- Token JWT chỉ chứa `sub`; quyền hiệu lực được tra lại từ CSDL ở **mỗi request** (`backend/middleware/auth.js`), nên gỡ vai trò có hiệu lực ngay.
- Endpoint gắn với permission (`requirePermission`), không so sánh tên vai trò.
- Chống leo thang đặc quyền (BR-02) dùng `missingPermissions` trong `backend/utils/rbac.js`.
- Mọi lỗi theo dạng `{ error: { code, message, details? } }`; trường lạ bị chặn bằng allow-list (`notAllowedFields`).
- Mở rộng đã làm: `GET /users/:userId/permissions`, `GET /roles/:roleId/users`, ETag/304 cho `GET /permissions`.
