// Chạy Backend với MongoDB trong bộ nhớ (chỉ để phát triển/kiểm thử cục bộ, không cần cài MongoDB)
process.env.JWT_SECRET = process.env.JWT_SECRET || "dev-only-secret";
process.env.CORS_ORIGINS = process.env.CORS_ORIGINS || "http://127.0.0.1:5500,http://localhost:5500";
const { MongoMemoryServer } = require("mongodb-memory-server");
const mongoose = require("mongoose");

(async () => {
  const mongod = await MongoMemoryServer.create();
  await mongoose.connect(mongod.getUri("it4409_rbac"));
  await require("../seed").seed();
  const app = require("../server");
  const port = Number(process.env.PORT || 3001);
  app.listen(port, () => console.log(`Dev server (in-memory DB) http://localhost:${port}`));
})();
