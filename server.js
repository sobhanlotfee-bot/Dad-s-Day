const express = require("express");
const { Pool } = require("pg");
const crypto = require("crypto");

const app = express();
app.use(express.json({ limit: "8mb" }));

const allowedOrigin = process.env.ALLOWED_ORIGIN || "https://dadsday.onrender.com";
app.use((req, res, next) => {
  const origin = req.headers.origin;
  if (!origin || origin === allowedOrigin) {
    res.setHeader("Access-Control-Allow-Origin", allowedOrigin);
    res.setHeader("Vary", "Origin");
    res.setHeader("Access-Control-Allow-Methods", "GET, POST, DELETE, OPTIONS");
    res.setHeader("Access-Control-Allow-Headers", "Content-Type, X-Delete-Token, X-Admin-Token");
  }
  if (req.method === "OPTIONS") return res.sendStatus(204);
  next();
});

const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  ssl: process.env.DATABASE_URL && !process.env.DATABASE_URL.includes("localhost")
    ? { rejectUnauthorized: false }
    : false,
  max: 5,
});

const recentPosts = new Map();
const recentAdminChecks = new Map();
function adminRateLimit(req, res, next) {
  const key = req.ip || "unknown";
  const now = Date.now();
  const last = recentAdminChecks.get(key) || 0;
  if (now - last < 5000) return res.status(429).json({ error: "لطفاً چند لحظه صبر کن." });
  recentAdminChecks.set(key, now);
  next();
}
function rateLimit(req, res, next) {
  const key = req.ip || "unknown";
  const now = Date.now();
  const last = recentPosts.get(key) || 0;
  if (now - last < 5000) {
    return res.status(429).json({ error: "لطفاً چند لحظه صبر کن." });
  }
  recentPosts.set(key, now);
  next();
}

app.get("/health", (_req, res) => res.json({ ok: true }));

function validAdminToken(token) {
  const expected = process.env.ADMIN_DELETE_TOKEN || "";
  if (!expected || typeof token !== "string" || !token) return false;
  const supplied = Buffer.from(token);
  const configured = Buffer.from(expected);
  return supplied.length === configured.length && crypto.timingSafeEqual(supplied, configured);
}

app.post("/admin/verify", adminRateLimit, (req, res) => {
  if (!validAdminToken(req.get("X-Admin-Token") || "")) {
    return res.status(401).json({ error: "رمز مدیریت درست نیست." });
  }
  res.json({ ok: true });
});


app.get("/site-images", async (_req, res) => {
  try {
    const result = await pool.query(
      "SELECT id, section, data_url, created_at FROM site_images ORDER BY created_at ASC"
    );
    res.json(result.rows);
  } catch (error) {
    console.error("site images read failed", error);
    res.status(503).json({ error: "دریافت عکس‌ها موقتاً ممکن نیست." });
  }
});

app.post("/admin/site-images", async (req, res) => {
  if (!validAdminToken(req.get("X-Admin-Token") || "")) {
    return res.status(401).json({ error: "دسترسی مدیریت لازم است." });
  }
  const section = req.body.section;
  const dataUrl = req.body.dataUrl;
  if (!["photo", "hero", "gallery", "audio", "background_audio", "surprise"].includes(section) || typeof dataUrl !== "string") {
    return res.status(400).json({ error: "اطلاعات فایل معتبر نیست." });
  }
  const isAudio = section === "audio" || section === "background_audio";
  const match = isAudio
    ? dataUrl.match(/^data:audio\/(mpeg|mp4|wav|x-wav|ogg|webm|aac|x-m4a);base64,([A-Za-z0-9+/]+=*)$/)
    : dataUrl.match(/^data:image\/(jpeg|png|webp);base64,([A-Za-z0-9+/]+=*)$/);
  if (!match) return res.status(400).json({ error: isAudio ? "فرمت صوتی پشتیبانی‌نشده است." : "فقط عکس JPG، PNG یا WebP قابل قبول است." });
  const fileBytes = Buffer.from(match[2], "base64");
  if (!fileBytes.length || fileBytes.length > 5 * 1024 * 1024) {
    return res.status(413).json({ error: "حجم هر فایل باید حداکثر ۵ مگابایت باشد." });
  }
  const client = await pool.connect();
  try {
    await client.query("BEGIN");
    const result = await client.query(
      "INSERT INTO site_images (section, data_url) VALUES ($1, $2) RETURNING id, section, data_url, created_at",
      [section, dataUrl]
    );
    if (section === "audio" || section === "background_audio" || section === "surprise") {
      await client.query("DELETE FROM site_images WHERE section = $1 AND id <> $2", [section, result.rows[0].id]);
    }
    await client.query("COMMIT");
    res.status(201).json(result.rows[0]);
  } catch (error) {
    await client.query("ROLLBACK");
    console.error("site media write failed", error);
    res.status(503).json({ error: "ذخیره فایل موقتاً ممکن نیست." });
  } finally {
    client.release();
  }
});

app.delete("/admin/site-images/:id", async (req, res) => {
  if (!validAdminToken(req.get("X-Admin-Token") || "")) {
    return res.status(401).json({ error: "دسترسی مدیریت لازم است." });
  }
  const id = req.params.id;
  if (!/^\d+$/.test(id)) return res.status(400).json({ error: "شناسه عکس معتبر نیست." });
  try {
    const result = await pool.query("DELETE FROM site_images WHERE id = $1 RETURNING id", [id]);
    if (!result.rowCount) return res.status(404).json({ error: "عکس پیدا نشد." });
    res.json({ ok: true });
  } catch (error) {
    console.error("site image delete failed", error);
    res.status(503).json({ error: "حذف عکس موقتاً ممکن نیست." });
  }
});

app.get("/messages", async (_req, res) => {
  try {
    const result = await pool.query(
      "SELECT id, sender AS \"from\", message AS words, created_at FROM public_messages ORDER BY created_at DESC LIMIT 100"
    );
    res.json(result.rows);
  } catch (error) {
    console.error("messages read failed", error);
    res.status(503).json({ error: "دریافت پیام‌ها موقتاً ممکن نیست." });
  }
});

app.post("/messages", rateLimit, async (req, res) => {
  const sender = typeof req.body.from === "string" ? req.body.from.trim() : "";
  const message = typeof req.body.words === "string" ? req.body.words.trim() : "";
  if (!sender || !message || sender.length > 45 || message.length > 500) {
    return res.status(400).json({ error: "نام یا پیام معتبر نیست." });
  }
  const deleteToken = crypto.randomBytes(32).toString("hex");
  const tokenHash = crypto.createHash("sha256").update(deleteToken).digest("hex");
  try {
    const result = await pool.query(
      "INSERT INTO public_messages (sender, message, delete_token_hash) VALUES ($1, $2, $3) RETURNING id, sender AS \"from\", message AS words, created_at",
      [sender, message, tokenHash]
    );
    res.status(201).json({ ...result.rows[0], deleteToken });
  } catch (error) {
    console.error("messages write failed", error);
    res.status(503).json({ error: "ذخیره پیام موقتاً ممکن نیست." });
  }
});

app.delete("/messages/:id", rateLimit, async (req, res) => {
  const id = req.params.id;
  const token = req.get("X-Delete-Token") || "";
  const adminToken = req.get("X-Admin-Token") || "";
  if (!/^\d+$/.test(id) || token.length > 200 || adminToken.length > 500) {
    return res.status(400).json({ error: "درخواست حذف معتبر نیست." });
  }
  try {
    let result;
    if (validAdminToken(adminToken)) {
      result = await pool.query("DELETE FROM public_messages WHERE id = $1 RETURNING id", [id]);
    } else if (token) {
      const tokenHash = crypto.createHash("sha256").update(token).digest("hex");
      result = await pool.query("DELETE FROM public_messages WHERE id = $1 AND delete_token_hash = $2 RETURNING id", [id, tokenHash]);
    } else {
      return res.status(403).json({ error: "اجازه حذف این پیام را نداری." });
    }
    if (!result.rowCount) return res.status(404).json({ error: "پیام پیدا نشد یا اجازه حذف آن را نداری." });
    res.json({ ok: true });
  } catch (error) {
    console.error("message delete failed", error);
    res.status(503).json({ error: "حذف پیام موقتاً ممکن نیست." });
  }
});

async function start() {
  if (!process.env.DATABASE_URL) throw new Error("DATABASE_URL is required");
  await pool.query(`
    CREATE TABLE IF NOT EXISTS public_messages (
      id BIGSERIAL PRIMARY KEY,
      sender VARCHAR(45) NOT NULL,
      message VARCHAR(500) NOT NULL,
      delete_token_hash TEXT,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    )
  `);
  await pool.query("ALTER TABLE public_messages ADD COLUMN IF NOT EXISTS delete_token_hash TEXT");
  await pool.query(`
    CREATE TABLE IF NOT EXISTS site_images (
      id BIGSERIAL PRIMARY KEY,
      section VARCHAR(20) NOT NULL,
      data_url TEXT NOT NULL,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    )
  `);
  await pool.query("ALTER TABLE site_images DROP CONSTRAINT IF EXISTS site_images_section_check");
  await pool.query("ALTER TABLE site_images ADD CONSTRAINT site_images_section_check CHECK (section IN ('photo', 'hero', 'gallery', 'audio', 'background_audio', 'surprise'))");
  const port = process.env.PORT || 10000;
  app.listen(port, "0.0.0.0", () => console.log(`Dad's Day API listening on ${port}`));
}

start().catch(error => {
  console.error("API startup failed", error);
  process.exit(1);
});
