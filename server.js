import express from "express";
import cors from "cors";
import path from "path";
import { fileURLToPath } from "url";
//import sqlite3 from "sqlite3";
//import { open } from "sqlite";
import helmet from "helmet";
import session from "express-session";
//import SQLiteStoreFactory from "connect-sqlite3";
import bcrypt from "bcryptjs";
import csrf from "csurf";
import rateLimit from "express-rate-limit";
import { body, validationResult } from "express-validator";
import fs from "fs";
import multer from "multer";
import { randomUUID } from "crypto";
// if Node < 18:
//import fetch from "node-fetch";
//mysql
import mysql from "mysql2/promise";
import MySQLStoreFactory from "express-mysql-session";


const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

// paystack config from env
const PAYSTACK_SECRET = process.env.PAYSTACK_SECRET; // must be set in env
if (!PAYSTACK_SECRET) {
  throw new Error("PAYSTACK_SECRET is not set. Add your live secret key to the environment.");
}
const ASSESSMENT_PRICE_GHS = Number(process.env.ASSESSMENT_PRICE_GHS || 2500);
const BASE_URL = process.env.BASE_URL || "https://www.aveinkedughana.com"; // your app URL

// --- Admin login (fixed credentials) ---
const ADMIN_EMAIL = process.env.ADMIN_EMAIL || "info@aveinkedughana.com";
// IMPORTANT: replace REPLACE_WITH_BCRYPT_HASH with a real bcrypt hash (see step 3)
const ADMIN_PASS_HASH = process.env.ADMIN_PASS_HASH || "$2b$12$pdLovzM0RPLFDe4XnvaCK.1pxLpVpZ1oHdesqNleRLnil21H0H1Lu";



const app = express();
app.use(cors());
app.use(express.json());
app.use(express.urlencoded({ extended: false })); // ← add this


// Helmet security headers
app.use(helmet({
  contentSecurityPolicy: false // keep simple while we embed inline EJS/CSS
}));

// Sessions (SQLite-backed)
const MySQLStore = MySQLStoreFactory(session);
const IS_PROD = process.env.NODE_ENV === "production";
const USING_HTTPS = IS_PROD && (process.env.BASE_URL || "").startsWith("https://");

if (IS_PROD) app.set("trust proxy", 1);

app.use(session({
  store: new MySQLStore(
    {
      host: process.env.DB_HOST,
      port: 3306,
      user: process.env.DB_USER,
      password: process.env.DB_PASSWORD,
      database: process.env.DB_NAME,
      clearExpired: true,
      checkExpirationInterval: 15 * 60 * 1000,
      expiration: 30 * 60 * 1000
    },
    pool  // reuse pool
  ),
  secret: process.env.SESSION_SECRET,
  resave: false,
  saveUninitialized: false,
  rolling: true,
  cookie: {
    httpOnly: true,
    sameSite: "lax",
    secure: USING_HTTPS,
    maxAge: 30 * 60 * 1000
  }
}));


// Inactivity timeout: 30 minutes
app.use((req, res, next) => {
  const MAX_IDLE = 30 * 60 * 1000;
  if (req.session && req.session.user) {
    const now = Date.now();
    const last = req.session.lastActivity || now;
    if (now - last > MAX_IDLE) {
      return req.session.destroy(() =>
        res.redirect('/auth/login?timeout=1')
      );
    }
    req.session.lastActivity = now;   // update activity timestamp
  }
  next();
});


// CSRF (must be after session)
const csrfProtection = csrf();

// --- MySQL connection pool ---
const pool = mysql.createPool({
  host: process.env.DB_HOST,
  user: process.env.DB_USER,
  password: process.env.DB_PASSWORD,
  database: process.env.DB_NAME,
  waitForConnections: true,
  connectionLimit: 10,
  charset: "utf8mb4"
});

// SQLite-style helpers so the rest of your code barely changes
async function dbGet(sql, params = []) {
  const [rows] = await pool.query(sql, params);
  return rows[0] || null;
}
async function dbAll(sql, params = []) {
  const [rows] = await pool.query(sql, params);
  return rows;
}
async function dbRun(sql, params = []) {
  const [result] = await pool.execute(sql, params);
  return result; // result.insertId available for INSERTs
}


// apply CSRF to non-API routes only
// IMPORTANT: skip multipart POSTs where Multer must run before csurf
app.use((req, res, next) => {
  if (req.path.startsWith('/api/')) return next(); // skip APIs

  // These POSTs use Multer on the route; csurf must run AFTER Multer there
  if (req.method === 'POST' && req.path === '/assessment') return next();
  if (req.method === 'POST' && req.path === '/admin/upload-to-portal') return next();
  if (req.method === 'POST' && req.path === '/portal/todo') return next();
  if (req.method === 'POST' && req.path === '/admin/payment_request') return next();

  return csrfProtection(req, res, next);
});


// expose token to views (only when CSRF is active)
app.use((req, res, next) => {
  const needToken =
    !req.path.startsWith('/api/') &&
    (req.method === 'GET' || req.method === 'HEAD');
  if (needToken) {
    try { res.locals.csrfToken = req.csrfToken(); } catch {}
  }
  next();
});


const authLimiter = rateLimit({
  windowMs: 10 * 60 * 1000, // 10 min
  max: 50,                  // 50 requests per 10 min per IP
  standardHeaders: true,
  legacyHeaders: false
});
app.use(['/auth/login', '/auth/register', '/auth/forgot', '/auth/verify', '/auth/reset'], authLimiter);


// --- Views (EJS) + where templates live ---
app.set('view engine', 'ejs');
app.set('views', path.join(__dirname, 'views'));

// Uploads dir
const uploadDir = path.join(__dirname, "uploads");
if (!fs.existsSync(uploadDir)) fs.mkdirSync(uploadDir, { recursive: true });

// Serve uploaded files if you need to preview (secured later if needed)
app.use("/uploads", express.static(uploadDir));

const storage = multer.diskStorage({
  destination: (_req, _file, cb) => cb(null, uploadDir),
  filename: (_req, file, cb) => {
    const ext = path.extname(file.originalname).toLowerCase();
    cb(null, `${Date.now()}-${randomUUID()}${ext}`);
  }
});
const allowed = new Set([".pdf", ".doc", ".docx", ".jpg", ".jpeg", ".png"]);
const fileFilter = (_req, file, cb) => {
  const ok = allowed.has(path.extname(file.originalname).toLowerCase());
  cb(ok ? null : new Error("Invalid file type"), ok);
};
const upload = multer({
  storage,
  fileFilter,
  limits: { fileSize: 5 * 1024 * 1024 } // 5MB each
});


// --- SQLite setup (local file db) ---
const db = await open({
  filename: path.join(__dirname, "aveink.db"),
  driver: sqlite3.Database
});

await dbRun(`
  CREATE TABLE IF NOT EXISTS inquiries (
    id INTEGER PRIMARY KEY AUTO_INCREMENT,
    created_at TEXT DEFAULT (datetime('now')),
    full_name TEXT NOT NULL,
    whatsapp TEXT NOT NULL,
    service TEXT NOT NULL,
    destination TEXT,
    user_agent TEXT,
    page_url TEXT
  )
`);
await dbRun(`
CREATE TABLE IF NOT EXISTS contacts (
    id INTEGER PRIMARY KEY AUTO_INCREMENT,
    created_at TEXT DEFAULT (datetime('now')),
    full_name TEXT NOT NULL,
    email TEXT NOT NULL,
    whatsapp TEXT NOT NULL,
    service TEXT NOT NULL,
    goal TEXT
  )
  `);

await dbRun(`
  CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTO_INCREMENT,
    created_at TEXT DEFAULT (datetime('now')),
    email TEXT NOT NULL UNIQUE,
    full_name TEXT NOT NULL,
    password_hash TEXT NOT NULL,
    is_active INTEGER NOT NULL DEFAULT 1
  );
`);

await dbRun(`
  CREATE TABLE IF NOT EXISTS security_questions (
    id INTEGER PRIMARY KEY AUTO_INCREMENT,
    question TEXT NOT NULL UNIQUE
  );
`);

await dbRun(`
  CREATE TABLE IF NOT EXISTS user_security_answers (
    id INTEGER PRIMARY KEY AUTO_INCREMENT,
    user_id INTEGER NOT NULL,
    question_id INTEGER NOT NULL,
    answer_hash TEXT NOT NULL,
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,
    FOREIGN KEY (question_id) REFERENCES security_questions(id) ON DELETE CASCADE
  );
`);

// seed default questions once
await dbRun(`
  INSERT IGNORE INTO security_questions (id, question) VALUES
  (1,'What city were you born in?'),
  (2,'What was the name of your first school?'),
  (3,'What is your mother''s maiden name?'),
  (4,'What is the name of your favorite teacher?'),
  (5,'What is the name of your childhood best friend?')
`);

await dbRun(`
  CREATE TABLE IF NOT EXISTS assessments (
    id INTEGER PRIMARY KEY AUTO_INCREMENT,
    user_id INTEGER NOT NULL,
    created_at TEXT DEFAULT (datetime('now')),
    full_name TEXT,
    dob TEXT,
    gender TEXT,
    marital_status TEXT,
    dependents INTEGER,
    city TEXT,
    address TEXT,
    whatsapp TEXT,
    phone TEXT,
    education_level TEXT,
    field_of_study TEXT,
    graduation_year INTEGER,
    institution TEXT,
    institution_country TEXT,
    job_title TEXT,
    years_experience REAL,
    industry TEXT,
    industries_json TEXT,
    job_offer_abroad TEXT,
    english_test TEXT,
    german_test TEXT,
    french_test TEXT,
    applied_visa_before TEXT,
    visa_refused TEXT,
    relatives_abroad TEXT,
    studied_or_worked_abroad TEXT,
    traveled_outside_ghana TEXT,
    travel_purpose TEXT,
    travel_duration TEXT,
    travel_year INTEGER,
    own_assets TEXT,
    proof_of_funds TEXT,
    services_json TEXT,
    resume_path TEXT,
    certificate_path TEXT,
    passport_path TEXT,
    paid INTEGER NOT NULL DEFAULT 0,
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
  );
`);

// --- One-time migration: add 'completed_assessment_path' column if missing
try {
  const cols = await dbAll(`PRAGMA table_info(assessments)`);
  const hasCompletedCol = cols.some(c => c.name === 'completed_assessment_path');
  if (!hasCompletedCol) {
    await dbRun(`ALTER TABLE assessments ADD COLUMN completed_assessment_path TEXT`);
    console.log('[DB] Added assessments.completed_assessment_path');
  }
} catch (e) {
  console.error('Failed to add completed_assessment_path column:', e);
}

// Ensure requests_json column exists (stores per-client admin requests)
{
  const cols = await dbAll(`PRAGMA table_info(assessments)`);
  const hasRequests = cols.some(c => c.name === 'requests_json');
  if (!hasRequests) {
    await dbRun(`ALTER TABLE assessments ADD COLUMN requests_json TEXT`);
  }
}

// --- One-time migration: add 'general_path' and 'agreement_path' if missing
try {
  const cols2 = await dbAll(`PRAGMA table_info(assessments)`);
  if (!cols2.some(c => c.name === 'general_path')) {
    await dbRun(`ALTER TABLE assessments ADD COLUMN general_path TEXT`);
    console.log('[DB] Added assessments.general_path');
  }
  if (!cols2.some(c => c.name === 'agreement_path')) {
    await dbRun(`ALTER TABLE assessments ADD COLUMN agreement_path TEXT`);
    console.log('[DB] Added assessments.agreement_path');
  }
} catch (e) {
  console.error('Failed to add general/agreement columns:', e);
}

// Ensure general_uploads_json column exists (stores client/admin uploads as an array of objects)
try {
  const cols = await dbAll(`PRAGMA table_info(assessments)`);
  const hasGeneralUploads = cols.some(c => c.name === 'general_uploads_json');
  if (!hasGeneralUploads) {
    await dbRun(`ALTER TABLE assessments ADD COLUMN general_uploads_json TEXT`);
    console.log('[DB] Added assessments.general_uploads_json');
  }
} catch (e) {
  console.error('Failed to ensure general_uploads_json column:', e);
}

// Ensure payment_requests column exists (stores admin payment requests per client)
{
  const cols = await dbAll(`PRAGMA table_info(assessments)`);
  const hasPaymentReqs = cols.some(c => c.name === 'payment_requests');
  if (!hasPaymentReqs) {
    await dbRun(`ALTER TABLE assessments ADD COLUMN payment_requests TEXT`);
    console.log('[DB] Added assessments.payment_requests');
  }
}


await dbRun(`
  CREATE TABLE IF NOT EXISTS subscribers (
    id INTEGER PRIMARY KEY AUTO_INCREMENT,
    created_at TEXT DEFAULT (datetime('now')),
    email TEXT NOT NULL UNIQUE
  );
`);



async function hashPassword(plain) {
  const salt = await bcrypt.genSalt(12);
  return bcrypt.hash(plain, salt);
}
async function verifyPassword(plain, hash) {
  return bcrypt.compare(plain, hash);
}

// We also hash answers with bcrypt (never store plain answers)
async function hashAnswer(plain) {
  const salt = await bcrypt.genSalt(12);
  return bcrypt.hash(plain.toLowerCase().trim(), salt);
}
async function verifyAnswer(plain, hash) {
  return bcrypt.compare(plain.toLowerCase().trim(), hash);
}

function requireAuth(req, res, next) {
  if (req.session?.user) return next();
  return res.redirect('/auth/login');
}

function ensurePaid(req, res, next) {
  if (req.session.assessmentPaid === true) return next();
  // Redirect so the GET /assessment can mint a fresh CSRF token
  return res.redirect('/assessment?paymentRequired=1');
}




// --- API: save inquiry ---
app.post("/api/inquiries", async (req, res) => {
  try {
    const { full_name, whatsapp, service, destination, user_agent, page_url } = req.body || {};
    if (!full_name || !whatsapp || !service) {
      return res.status(400).json({ ok: false, error: "Missing required fields." });
    }

    await dbRun(
      `INSERT INTO inquiries (full_name, whatsapp, service, destination, user_agent, page_url)
       VALUES (?, ?, ?, ?, ?, ?)`,
      [full_name, whatsapp, service, destination || null, user_agent || null, page_url || null]
    );

    res.json({ ok: true });
  } catch (err) {
    console.error(err);
    res.status(500).json({ ok: false, error: "Server error" });
  }
});

// --- API: save contact request ---
app.post("/api/contacts", async (req, res) => {
  try {
    const { full_name, email, whatsapp, service, goal } = req.body || {};
    if (!full_name || !email || !whatsapp || !service) {
      return res.status(400).json({ ok: false, error: "Missing required fields." });
    }

    await dbRun(
      `INSERT INTO contacts (full_name, email, whatsapp, service, goal)
       VALUES (?, ?, ?, ?, ?)`,
      [full_name, email, whatsapp, service, goal || null]
    );

    res.json({ ok: true });
  } catch (err) {
    console.error(err);
    res.status(500).json({ ok: false, error: "Server error" });
  }
});

// --- API: save email subscriber ---
app.post("/api/subscribers", async (req, res) => {
  try {
    const { email } = req.body || {};
    if (!email || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
      return res.status(400).json({ ok: false, error: "Valid email is required." });
    }

    try {
      await dbRun(`INSERT INTO subscribers (email) VALUES (?)`, [email.toLowerCase()]);
    } catch (e) {
      // Ignore duplicate emails gracefully
      if (String(e?.message || "").includes("UNIQUE")) {
        return res.json({ ok: true, duplicate: true });
      }
      throw e;
    }

    res.json({ ok: true });
  } catch (err) {
    console.error(err);
    res.status(500).json({ ok: false, error: "Server error" });
  }
});

// (Optional) list subscribers for admin pages
app.get("/api/subscribers", async (_req, res) => {
  try {
    const rows = await dbAll(`SELECT * FROM subscribers ORDER BY created_at DESC`);
    res.json(rows);
  } catch (e) {
    console.error(e);
    res.status(500).json({ ok: false, error: "Server error" });
  }
});



// --- (optional) list endpoint to view saved leads in browser ---
app.get("/api/inquiries", async (_req, res) => {
  const rows = await dbAll(`SELECT * FROM inquiries ORDER BY created_at DESC`);
  res.json(rows);
});

// --- (optional) list endpoint to view saved contact requests in browser ---
app.get("/api/contacts", async (_req, res) => {
  const rows = await dbAll(`SELECT * FROM contacts ORDER BY created_at DESC`);
  res.json(rows);
});

// Admin: Consultations (list all contacts, with optional date filtering)
app.get('/admin/consultations', requireAdmin, async (req, res) => {
  try {
    const { from, to } = req.query;
    const dateRx = /^\d{4}-\d{2}-\d{2}$/; // YYYY-MM-DD

    const where = [];
    const params = [];

    if (from && dateRx.test(from)) {
      where.push("date(created_at) >= date(?)");
      params.push(from);
    }
    if (to && dateRx.test(to)) {
      where.push("date(created_at) <= date(?)");
      params.push(to);
    }

    const sql = `
      SELECT *
        FROM contacts
        ${where.length ? 'WHERE ' + where.join(' AND ') : ''}
        ORDER BY created_at DESC
    `;
    const rows = await dbAll(sql, params);

    res.render('admin/consultations', {
      rows,
      csrfToken: req.csrfToken(),
      filters: {
        from: (from && dateRx.test(from)) ? from : '',
        to: (to && dateRx.test(to)) ? to : ''
      }
    });
  } catch (e) {
    console.error(e);
    res.status(500).send('Failed to load consultations');
  }
});

// Admin: Call backs (list all callbacks, with optional date filtering)
app.get('/admin/callbacks', requireAdmin, async (req, res) => {
  try {
    const { from, to } = req.query;
    const dateRx = /^\d{4}-\d{2}-\d{2}$/; // YYYY-MM-DD

    const where = [];
    const params = [];

    if (from && dateRx.test(from)) {
      where.push("date(created_at) >= date(?)");
      params.push(from);
    }
    if (to && dateRx.test(to)) {
      where.push("date(created_at) <= date(?)");
      params.push(to);
    }

    const sql = `
      SELECT *
        FROM inquiries
        ${where.length ? 'WHERE ' + where.join(' AND ') : ''}
        ORDER BY created_at DESC
    `;
    const rows = await dbAll(sql, params);

    res.render('admin/callbacks', {
      rows,
      csrfToken: req.csrfToken(),
      filters: {
        from: (from && dateRx.test(from)) ? from : '',
        to: (to && dateRx.test(to)) ? to : ''
      }
    });
  } catch (e) {
    console.error(e);
    res.status(500).send('Failed to load callbacks');
  }
});

// --- (optional) list endpoint to view saved leads in browser ---
app.get("/api/subscribers", async (_req, res) => {
  const rows = await dbAll(`SELECT * FROM subscribers ORDER BY created_at DESC`);
  res.json(rows);
});

// Admin: Subscribers (list all subscribers, with optional date filtering)
app.get('/admin/subscribers', requireAdmin, async (req, res) => {
  try {
    const { from, to } = req.query;
    const dateRx = /^\d{4}-\d{2}-\d{2}$/; // YYYY-MM-DD

    const where = [];
    const params = [];

    if (from && dateRx.test(from)) {
      where.push("date(created_at) >= date(?)");
      params.push(from);
    }
    if (to && dateRx.test(to)) {
      where.push("date(created_at) <= date(?)");
      params.push(to);
    }

    const sql = `
      SELECT *
        FROM subscribers
        ${where.length ? 'WHERE ' + where.join(' AND ') : ''}
        ORDER BY created_at DESC
    `;
    const rows = await dbAll(sql, params);

    res.render('admin/subscribers', {
      rows,
      csrfToken: req.csrfToken(),
      filters: {
        from: (from && dateRx.test(from)) ? from : '',
        to: (to && dateRx.test(to)) ? to : ''
      }
    });
  } catch (e) {
    console.error(e);
    res.status(500).send('Failed to load subscribers');
  }
});

// ADMIN: Clients (paid assessments with matched email) + date filter
app.get('/admin/clients', requireAdmin, async (req, res) => {
  try {
    const { from, to } = req.query;

    const where = ['a.paid = 1'];
    const params = [];

    if (from) { where.push('DATE(a.created_at) >= DATE(?)'); params.push(from); }
    if (to)   { where.push('DATE(a.created_at) <= DATE(?)'); params.push(to); }

    const rows = await dbAll(
      `
      SELECT
        a.*,
        u.email AS email_by_user_id,
        COALESCE(
          u.email,
          (SELECT email FROM users WHERE LOWER(TRIM(full_name)) = LOWER(TRIM(a.full_name)) LIMIT 1)
        ) AS matched_email
      FROM assessments a
      LEFT JOIN users u ON u.id = a.user_id
      WHERE ${where.join(' AND ')}
      ORDER BY a.created_at DESC
      `,
      params
    );

    res.render('admin/clients', {
      csrfToken: req.csrfToken(),
      rows,
      from: from || '',
      to: to || ''
    });
  } catch (e) {
    console.error(e);
    res.status(500).send('Server error loading clients');
  }
});

// ADMIN: Single client detail
app.get('/admin/clients/:id', requireAdmin, async (req, res) => {
  try {
    const id = Number(req.params.id);
    const r = await dbGet(
      `
      SELECT
        a.*,
        u.email AS email_by_user_id,
        COALESCE(
          u.email,
          (SELECT email FROM users WHERE LOWER(TRIM(full_name)) = LOWER(TRIM(a.full_name)) LIMIT 1)
        ) AS matched_email
      FROM assessments a
      LEFT JOIN users u ON u.id = a.user_id
      WHERE a.id = ?
      `,
      [id]
    );
    if (!r) return res.status(404).send('Client not found');

    // parse JSON fields for convenience
    const services = (() => { try { return JSON.parse(r.services_json || '[]'); } catch { return []; } })();
    const industries = (() => { try { return JSON.parse(r.industries_json || '[]'); } catch { return []; } })();

    res.render('admin/client_detail', {
      csrfToken: req.csrfToken(),
      r,
      services,
      industries
    });
  } catch (e) {
    console.error(e);
    res.status(500).send('Server error loading client');
  }
});


// Admin: Requests (loads paid clients for the dropdown)
app.get('/admin/requests', requireAdmin, async (req, res) => {
  try {
    const paidClients = await dbAll(`
      SELECT 
        a.id         AS assessment_id,
        a.full_name  AS full_name,
        a.created_at AS created_at,
        u.email      AS email
      FROM assessments a
      LEFT JOIN users u ON u.id = a.user_id
      WHERE a.paid = 1
      ORDER BY a.created_at DESC
    `);

    res.render('admin/requests', {
      adminEmail: (req.session?.admin?.email) || 'info@aveinkedughana.com',
      csrfToken: typeof req.csrfToken === 'function' ? req.csrfToken() : (res.locals.csrfToken || ''),
      paidClients,
      flash: null
    });
  } catch (e) {
    console.error(e);
    res.status(500).render('admin/requests', {
      adminEmail: (req.session?.admin?.email) || 'info@aveinkedughana.com',
      csrfToken: typeof req.csrfToken === 'function' ? req.csrfToken() : (res.locals.csrfToken || ''),
      paidClients: [],
      flash: { type: 'error', msg: 'Could not load clients' }
    });
  }
});

// Safe JSON parse helper
app.post('/admin/requests', csrfProtection, async (req, res) => {
  try {
    const {
      client_assessment_id,  // required: chosen from dropdown
      type,                  // 'document' | 'info' | 'question'
      title,
      message,
      due_date,
      required
    } = req.body;

    if (!client_assessment_id) {
      return res.redirect('/admin/requests?error=select_client');
    }

    // Normalize allowed types from checkboxes
    let allowed = req.body['allowed_types[]'];
    if (!allowed) allowed = [];
    if (!Array.isArray(allowed)) allowed = [allowed];

    // Verify the selected assessment exists and is paid
    const assessment = await dbGet(
      `SELECT * FROM assessments WHERE id = ? AND paid = 1`,
      [Number(client_assessment_id)]
    );
    if (!assessment) return res.redirect('/admin/requests?error=not_found');

    // Build new request object
    const newReq = {
      id: randomUUID(),
      created_at: new Date().toISOString(),
      type: (type || 'document'),
      title: (title || '').trim(),
      message: (message || '').trim(),
      allowed_types: allowed,
      due_date: due_date || null,
      required: String(required) === '1',
      status: 'open'
    };

    // Append to existing requests_json
    const existing = safeParse(assessment.requests_json);
    existing.push(newReq);

    await dbRun(
      `UPDATE assessments SET requests_json = ? WHERE id = ?`,
      [JSON.stringify(existing), assessment.id]
    );

    return res.redirect('/admin/requests?saved=1');
  } catch (e) {
    console.error(e);
    return res.redirect('/admin/requests?error=1');
  }
});


// ---------- CLIENT PORTAL: REQUESTS (view + toggle status) ----------
app.get('/portal/requests', requireAuth, async (req, res) => {
  // Only paid users can access the portal
  const hasPaid = await dbGet(
    `SELECT 1 FROM assessments WHERE user_id = ? AND paid = 1 LIMIT 1`,
    [req.session.user.id]
  );
  if (!hasPaid) return res.redirect('/assessment?need_payment=1');

  // Collect requests across all assessments for this user (newest first)
  const rows = await dbAll(
    `SELECT id, created_at, requests_json
       FROM assessments
      WHERE user_id = ?
      ORDER BY created_at DESC`,
    [req.session.user.id]
  );

  const items = [];
  for (const r of rows) {
    const list = safeParse(r.requests_json);
    if (Array.isArray(list)) {
      for (const it of list) {
        items.push({
          ...it,
          assessment_id: r.id,                 // needed to update the right record
          assessment_created_at: r.created_at, // fallback for ordering if request has no created_at
        });
      }
    }
  }
  // newest first
  items.sort((a, b) => {
    const aT = new Date(a.created_at || a.assessment_created_at).getTime();
    const bT = new Date(b.created_at || b.assessment_created_at).getTime();
    return bT - aT;
  });

  res.render('portal/requests', {
    user: req.session.user,
    items,
    csrfToken: req.csrfToken()
  });
});

// Safe JSON parse helper
app.post('/portal/requests/update', requireAuth, csrfProtection, async (req, res) => {
  try {
    const { assessment_id, request_id, status } = req.body;

    // Ensure this assessment belongs to the logged-in user
    const a = await dbGet(
      `SELECT id, user_id, requests_json
         FROM assessments
        WHERE id = ? AND user_id = ?`,
      [Number(assessment_id), req.session.user.id]
    );
    if (!a) return res.redirect('/portal/requests?error=not_found');

    const list = safeParse(a.requests_json);
    const idx = Array.isArray(list) ? list.findIndex(r => r.id === request_id) : -1;
    if (idx === -1) return res.redirect('/portal/requests?error=not_found');

    const nowIso = new Date().toISOString();
    if (status === 'resolved') {
      list[idx].status = 'resolved';
      list[idx].resolved_at = nowIso;
      list[idx].resolved_by = 'client';
    } else {
      list[idx].status = 'open';
      delete list[idx].resolved_at;
      delete list[idx].resolved_by;
    }

    await dbRun(
      `UPDATE assessments SET requests_json = ? WHERE id = ?`,
      [JSON.stringify(list), a.id]
    );

    return res.redirect('/portal/requests?saved=1');
  } catch (e) {
    console.error(e);
    return res.redirect('/portal/requests?error=1');
  }
});


// --- Pages ---
app.get('/', (_req, res) => {
  // Renders /views/index.ejs (create this file)
  res.render('index');
});


// ---------- AUTH: REGISTER ----------
app.get('/auth/register', async (req, res) => {
  const qs = await dbAll('SELECT id, question FROM security_questions ORDER BY id');
  res.render('auth/register', { questions: qs, errors: [], values: {} });
});

app.post(
  '/auth/register',
  body('full_name').trim().isLength({ min: 2 }).withMessage('Full name required'),
  body('email').isEmail().withMessage('Valid email required').bail().custom(async (email) => {
    const row = await dbGet('SELECT id FROM users WHERE email = ?', [email.toLowerCase()]);
    if (row) throw new Error('Email already registered');
  }),
  body('password').isLength({ min: 8 }).withMessage('Password must be at least 8 characters'),
  body('q1').isInt(), body('a1').trim().isLength({ min: 2 }),
  body('q2').isInt(), body('a2').trim().isLength({ min: 2 }),
  body('q3').isInt(), body('a3').trim().isLength({ min: 2 }),
  async (req, res) => {
    const errors = validationResult(req);
    const qs = await dbAll('SELECT id, question FROM security_questions ORDER BY id');
    if (!errors.isEmpty()) {
      return res.status(400).render('auth/register', { questions: qs, errors: errors.array(), values: req.body });
    }

    const { full_name, email, password, q1, a1, q2, a2, q3, a3 } = req.body;
    try {
      const passHash = await hashPassword(password);
      const result = await dbRun(
        `INSERT INTO users (email, full_name, password_hash) VALUES (?, ?, ?)`,
        [email.toLowerCase(), full_name.trim(), passHash]
      );
      const userId = result.insertId;

      const ah1 = await hashAnswer(a1);
      const ah2 = await hashAnswer(a2);
      const ah3 = await hashAnswer(a3);

      await dbRun(`INSERT INTO user_security_answers (user_id, question_id, answer_hash) VALUES (?, ?, ?)`, [userId, q1, ah1]);
      await dbRun(`INSERT INTO user_security_answers (user_id, question_id, answer_hash) VALUES (?, ?, ?)`, [userId, q2, ah2]);
      await dbRun(`INSERT INTO user_security_answers (user_id, question_id, answer_hash) VALUES (?, ?, ?)`, [userId, q3, ah3]);

      req.session.user = { id: userId, email: email.toLowerCase(), name: full_name.trim() };
      // Do not auto-login; send user to the Login page instead
      return res.redirect('/auth/login');
    } catch (e) {
      console.error(e);
      res.status(500).render('auth/register', { questions: qs, errors: [{ msg: 'Server error' }], values: req.body });
    }
  }
);

// ---------- AUTH: LOGIN ----------
app.get('/auth/login', (req, res) => {
  res.render('auth/login', { errors: [], values: {} });
});

app.post(
  '/auth/login',
  body('email').isEmail(),
  body('password').isLength({ min: 1 }),
  async (req, res) => {
    const errors = validationResult(req);
    if (!errors.isEmpty()) {
      return res.status(400).render('auth/login', { errors: errors.array(), values: req.body });
    }

    const { email, password } = req.body;
    try {
      const user = await dbGet(`SELECT * FROM users WHERE email = ? AND is_active = 1`, [email.toLowerCase()]);
      if (!user) return res.status(401).render('auth/login', { errors: [{ msg: 'Invalid credentials' }], values: req.body });

      const ok = await verifyPassword(password, user.password_hash);
      if (!ok) return res.status(401).render('auth/login', { errors: [{ msg: 'Invalid credentials' }], values: req.body });

      req.session.user = { id: user.id, email: user.email, name: user.full_name };
      res.redirect('/assessment');
    } catch (e) {
      console.error(e);
      res.status(500).render('auth/login', { errors: [{ msg: 'Server error' }], values: req.body });
    }
  }
);

// ---------- AUTH: LOGOUT ----------
app.post('/auth/logout', (req, res) => {
  req.session.destroy(() => res.redirect('/'));
});

// ---------- AUTH: FORGOT (security Q verification) ----------
app.get('/auth/forgot', (_req, res) => {
  res.render('auth/forgot', { errors: [], values: {} });
});

// Step 1: submit email
app.post('/auth/forgot',
  body('email').isEmail(),
  async (req, res) => {
    const errors = validationResult(req);
    if (!errors.isEmpty()) {
      return res.status(400).render('auth/forgot', { errors: errors.array(), values: req.body });
    }
    const { email } = req.body;
    const user = await dbGet(`SELECT id FROM users WHERE email = ?`, [email.toLowerCase()]);
    // Don't reveal existence; proceed to verify step if found.
    if (user) {
      // fetch 3 questions the user set
      const qrows = await dbAll(`
        SELECT q.id, q.question
        FROM user_security_answers usa
        JOIN security_questions q ON q.id = usa.question_id
        WHERE usa.user_id = ?
        LIMIT 3
      `, [user.id]);

      // store reset state in session (server-side)
      req.session.resetUserId = user.id;
      req.session.resetQuestions = qrows; // [{id,question},...]
      return res.redirect('/auth/verify');
    }
    // always act the same to avoid probing
    res.redirect('/auth/verify');
  }
);

// Step 2: answer questions
app.get('/auth/verify', (req, res) => {
  const qs = req.session.resetQuestions || [];
  if (!req.session.resetUserId || qs.length === 0) return res.redirect('/auth/forgot');
  res.render('auth/verify', { questions: qs, errors: [], values: {} });
});

app.post('/auth/verify', async (req, res) => {
  const uid = req.session.resetUserId;
  const qs = req.session.resetQuestions || [];
  if (!uid || qs.length === 0) return res.redirect('/auth/forgot');

  try {
    // get all stored answer hashes for this user
    const answers = await dbAll(`
      SELECT question_id, answer_hash FROM user_security_answers WHERE user_id = ?
    `, [uid]);

    // check at least 2 of 3 correct (simple policy)
    let correct = 0;
    for (const q of qs) {
      const provided = (req.body[`a_${q.id}`] || '').toString();
      const row = answers.find(r => r.question_id === q.id);
      if (row && await verifyAnswer(provided, row.answer_hash)) correct++;
    }
    if (correct >= 2) {
      req.session.resetOK = true;
      return res.redirect('/auth/reset');
    }
    return res.status(401).render('auth/verify', { questions: qs, errors: [{ msg: 'Answers did not match' }], values: req.body });
  } catch (e) {
    console.error(e);
    return res.status(500).render('auth/verify', { questions: qs, errors: [{ msg: 'Server error' }], values: req.body });
  }
});

// Step 3: set new password
app.get('/auth/reset', (req, res) => {
  if (!req.session.resetUserId || !req.session.resetOK) return res.redirect('/auth/forgot');
  res.render('auth/reset', { errors: [] });
});

app.post('/auth/reset',
  body('password').isLength({ min: 8 }).withMessage('Password must be at least 8 chars'),
  async (req, res) => {
    if (!req.session.resetUserId || !req.session.resetOK) return res.redirect('/auth/forgot');
    const errors = validationResult(req);
    if (!errors.isEmpty()) return res.status(400).render('auth/reset', { errors: errors.array() });

    const passHash = await hashPassword(req.body.password);
    await dbRun(`UPDATE users SET password_hash = ? WHERE id = ?`, [passHash, req.session.resetUserId]);

    // clear reset session flags
    req.session.resetUserId = null;
    req.session.resetQuestions = null;
    req.session.resetOK = null;

    res.redirect('/auth/login');
  }
);

// Client page
app.get('/client/', (_req, res) => {
  res.render('client'); // views/client.ejs
});


// Assessment (protected)
app.get('/assessment', requireAuth, (req, res) => {
  res.render('assessment', {
    user: req.session.user,
    csrfToken: req.csrfToken(),
    canSubmit: !!req.session.assessmentPaid,
    price: ASSESSMENT_PRICE_GHS
  });
});


// Save assessment (requires login + payment)
// Save assessment (requires login + payment)
app.post(
  "/assessment",
  requireAuth,
  ensurePaid,         // must be paid before accepting files
  upload.fields([
    { name: "resume", maxCount: 1 },
    { name: "certificate", maxCount: 1 },
    { name: "passport", maxCount: 1 }
  ]),
  csrfProtection,     // after Multer so csurf can read _csrf
  async (req, res) => {
    try {
      // Files
      const f = req.files || {};
      const resumePath      = f.resume?.[0]?.filename ? `/uploads/${f.resume[0].filename}` : null;
      const certificatePath = f.certificate?.[0]?.filename ? `/uploads/${f.certificate[0].filename}` : null;
      const passportPath    = f.passport?.[0]?.filename ? `/uploads/${f.passport[0].filename}` : null;

      await dbRun(`
        INSERT INTO assessments (
          user_id, full_name, dob, gender, marital_status, dependents, city, address,
          whatsapp, phone, education_level, field_of_study, graduation_year, institution,
          institution_country, job_title, years_experience, industry, industries_json,
          job_offer_abroad, english_test, german_test, french_test,
          applied_visa_before, visa_refused, relatives_abroad, studied_or_worked_abroad,
          traveled_outside_ghana, travel_purpose, travel_duration, travel_year,
          own_assets, proof_of_funds, services_json,
          resume_path, certificate_path, passport_path, paid
        ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
      `, [
        req.session.user.id,
        req.body.full_name || null,
        req.body.dob || null,
        req.body.gender || null,
        req.body.marital_status || null,
        req.body.dependents ? Number(req.body.dependents) : null,
        req.body.city || null,
        req.body.address || null,
        req.body.whatsapp || null,
        req.body.phone || null,
        req.body.education_level || null,
        req.body.field_of_study || null,
        req.body.graduation_year ? Number(req.body.graduation_year) : null,
        req.body.institution || null,
        req.body.institution_country || null,
        req.body.job_title || null,
        req.body.years_experience ? Number(req.body.years_experience) : null,
        req.body.industry || null,

        // ✅ Always save an ARRAY for industries[]
        JSON.stringify(
          Array.isArray(req.body["industries[]"])
            ? req.body["industries[]"]
            : (req.body["industries[]"] ? [req.body["industries[]"]] : [])
        ),

        req.body.job_offer_abroad || null,
        req.body.english_test || null,
        req.body.german_test || null,
        req.body.french_test || null,
        req.body.applied_visa_before || null,
        req.body.visa_refused || null,
        req.body.relatives_abroad || null,
        req.body.studied_or_worked_abroad || null,
        req.body.traveled_outside_ghana || null,
        req.body.travel_purpose || null,
        req.body.travel_duration || null,
        req.body.travel_year ? Number(req.body.travel_year) : null,
        req.body.own_assets || null,
        req.body.proof_of_funds || null,

        // ✅ Always save an ARRAY for services[]
        JSON.stringify(
          Array.isArray(req.body["services[]"])
            ? req.body["services[]"]
            : (req.body["services[]"] ? [req.body["services[]"]] : [])
        ),

        resumePath, certificatePath, passportPath,
        1 // paid
      ]);

      // consume the one-time payment flag
      req.session.assessmentPaid = false;

      return res.redirect("/assessment?submitted=1");
    } catch (err) {
      console.error(err);
      return res.status(400).render("assessment", {
        user: req.session.user,
        csrfToken: req.csrfToken(),
        canSubmit: !!req.session.assessmentPaid,
        price: ASSESSMENT_PRICE_GHS,
        errors: [{ msg: err.message || "Could not submit assessment" }]
      });
    }
  }
);



// Get my assessment submissions (JSON)
app.get('/api/assessment', requireAuth, async (req, res) => {
  try {
    const rows = await dbAll(
      `SELECT *
         FROM assessments
        ORDER BY created_at DESC`,
    );

    // make JSON fields easier to consume
    const data = rows.map(r => ({
      ...r,
      services: safeParse(r.services_json),
      industries: safeParse(r.industries_json),
    }));

    res.json({ ok: true, data });
  } catch (e) {
    console.error(e);
    res.status(500).json({ ok: false, error: 'Server error' });
  }
});

function safeParse(s) {
  try { return JSON.parse(s || '[]'); } catch { return []; }
}


// Start a payment and redirect user to Paystack checkout
app.get('/pay/start', requireAuth, async (req, res) => {
  try {
    const initBody = {
      email: req.session.user.email,
      amount: Math.round(ASSESSMENT_PRICE_GHS * 100), // cents
      currency: "GHS",
      callback_url: `${BASE_URL}/pay/callback`
    };

    const r = await fetch("https://api.paystack.co/transaction/initialize", {
      method: "POST",
      headers: {
        "Authorization": `Bearer ${PAYSTACK_SECRET}`,
        "Content-Type": "application/json"
      },
      body: JSON.stringify(initBody)
    }).then(r => r.json());

    if (!r.status) throw new Error(r.message || "Failed to initialize payment");

    // store reference server-side
    req.session.payRef = r.data.reference;

    return res.redirect(r.data.authorization_url);
  } catch (e) {
    console.error(e);
    return res.redirect('/assessment?pay_error=1');
  }
});

// Callback: Paystack redirects here with ?reference=...
app.get('/pay/callback', requireAuth, async (req, res) => {
  try {
    const ref = req.query.reference;
    if (!ref || ref !== req.session.payRef) {
      return res.redirect('/assessment?pay_mismatch=1');
    }

    const vr = await fetch(`https://api.paystack.co/transaction/verify/${encodeURIComponent(ref)}`, {
      headers: { "Authorization": `Bearer ${PAYSTACK_SECRET}` }
    }).then(r => r.json());

    const ok = vr.status &&
               vr.data?.status === "success" &&
               vr.data?.currency === "GHS" &&
               Number(vr.data?.amount) === Math.round(ASSESSMENT_PRICE_GHS * 100);

    if (!ok) return res.redirect('/assessment?pay_failed=1');

    // mark paid (server-side, trusted)
    req.session.assessmentPaid = true;
    req.session.payRef = null;

    return res.redirect('/assessment?paid=1');
  } catch (e) {
    console.error(e);
    return res.redirect('/assessment?pay_failed=1');
  }
});


// ---------- CLIENT PORTAL: LOGIN (only if paid) ----------
app.get('/portal/login', async (req, res) => {
  // If already logged in, send them where they belong
  if (req.session?.user) {
    const row = await dbGet(
      `SELECT 1 FROM assessments WHERE user_id = ? AND paid = 1 LIMIT 1`,
      [req.session.user.id]
    );
    return res.redirect(row ? '/portal' : '/assessment?need_payment=1');
  }
  // Render login page with CSRF
  return res.render('portal/login', { errors: [], values: {}, csrfToken: req.csrfToken() });
});

app.post(
  '/portal/login',
  body('email').isEmail(),
  body('password').isLength({ min: 1 }),
  async (req, res) => {
    const errors = validationResult(req);
    if (!errors.isEmpty()) {
      return res.status(400).render('portal/login', {
        errors: errors.array(),
        values: req.body,
        csrfToken: req.csrfToken()
      });
    }

    const { email, password } = req.body;
    try {
      const user = await dbGet(
        `SELECT * FROM users WHERE email = ? AND is_active = 1`,
        [email.toLowerCase()]
      );
      if (!user) {
        return res.status(401).render('portal/login', {
          errors: [{ msg: 'Invalid credentials' }],
          values: req.body,
          csrfToken: req.csrfToken()
        });
      }

      const ok = await verifyPassword(password, user.password_hash);
      if (!ok) {
        return res.status(401).render('portal/login', {
          errors: [{ msg: 'Invalid credentials' }],
          values: req.body,
          csrfToken: req.csrfToken()
        });
      }

      // Must have at least one paid assessment
      const paidRow = await dbGet(
        `SELECT 1 FROM assessments WHERE user_id = ? AND paid = 1 LIMIT 1`,
        [user.id]
      );
      if (!paidRow) {
        return res.status(403).render('portal/login', {
          errors: [{ msg: 'No paid assessment found for this account. Please complete payment to access the Client Portal.' }],
          values: { email }, // keep email filled in
          csrfToken: req.csrfToken()
        });
      }

      // Authenticated + paid → set session and enter portal
      req.session.user = { id: user.id, email: user.email, name: user.full_name };
      return res.redirect('/portal');
    } catch (e) {
      console.error(e);
      return res.status(500).render('portal/login', {
        errors: [{ msg: 'Server error' }],
        values: req.body,
        csrfToken: req.csrfToken()
      });
    }
  }
);

// ---------- CLIENT PORTAL: DASHBOARD (protected + paid) ----------
app.get('/portal', requireAuth, async (req, res) => {
  const row = await dbGet(
    `SELECT 1 FROM assessments WHERE user_id = ? AND paid = 1 LIMIT 1`,
    [req.session.user.id]
  );
  if (!row) return res.redirect('/assessment?need_payment=1');
  return res.render('portal/index', { user: req.session.user });
});


//
// -------- ADMIN ONLY LOGIN --------
function requireAdmin(req, res, next) {
  if (req.session?.admin === true) return next();
  return res.redirect('/admin/login');
}

// rate-limit the admin login endpoint too
app.use(['/admin/login'], authLimiter);

// GET: admin login page
app.get('/admin/login', (req, res) => {
  // csrfToken is already set globally by your middleware
  res.render('admin/login', { errors: [], values: {} });
});

// POST: admin login
app.post('/admin/login', csrfProtection, async (req, res) => {
  const { email, password } = req.body || {};
  const errors = [];

  // fixed email check
  if ((email || '').toLowerCase() !== ADMIN_EMAIL.toLowerCase()) {
    return res.status(401).render('admin/login', {
      errors: [{ msg: 'Invalid credentials' }],
      values: { email }
    });
  }

  // bcrypt compare against the stored hash
  try {
    const ok = await bcrypt.compare(password || '', ADMIN_PASS_HASH);
    if (!ok) {
      return res.status(401).render('admin/login', {
        errors: [{ msg: 'Invalid credentials' }],
        values: { email }
      });
    }
  } catch (e) {
    console.error(e);
    return res.status(500).render('admin/login', {
      errors: [{ msg: 'Server error' }],
      values: { email }
    });
  }

  // success → mark admin session
  req.session.admin = true;
  res.redirect('/admin');
});

// POST: admin logout
app.post('/admin/logout', (req, res) => {
  req.session.admin = false;
  res.redirect('/admin/login');
});

// Admin: upload a file to a specific column in assessments
app.post(
  '/admin/upload-to-portal',
  requireAdmin,
  upload.single('file'),
  csrfProtection,
  async (req, res) => {
    try {
      const { client_assessment_id, upload_to } = req.body;

      if (!client_assessment_id) return res.redirect('/admin/requests?error=select_client');
      const assessmentId = Number(client_assessment_id);

      // Ensure assessment exists
      const a = await dbGet(`SELECT id FROM assessments WHERE id = ?`, [assessmentId]);
      if (!a) return res.redirect('/admin/requests?error=not_found');

      if (!req.file) return res.redirect('/admin/requests?error=no_file');

      const filePath = `/uploads/${req.file.filename}`;
      const to = (upload_to || '').toLowerCase();

      // Decide which column to update
      let column = 'general_path';
      if (to === 'assessment') column = 'completed_assessment_path';
      else if (to === 'agreement') column = 'agreement_path';

      await dbRun(`UPDATE assessments SET ${column} = ? WHERE id = ?`, [filePath, assessmentId]);

      return res.redirect('/admin/requests?uploaded=1');
    } catch (e) {
      console.error(e);
      return res.redirect('/admin/requests?error=upload');
    }
  }
);


// ---------- CLIENT PORTAL: TODO (handle uploads; append to general_uploads_json) ----------
app.post(
  '/portal/todo',
  requireAuth,
  upload.array('files', 10),  // matches name="files" multiple
  csrfProtection,
  async (req, res) => {
    try {
      // user must have at least one paid assessment
      const assessment = await dbGet(
        `SELECT id, general_uploads_json
           FROM assessments
          WHERE user_id = ? AND paid = 1
          ORDER BY created_at DESC
          LIMIT 1`,
        [req.session.user.id]
      );
      if (!assessment) return res.redirect('/assessment?need_payment=1');

      // build new upload entry
      const files = (req.files || []).map(f => ({
        path: `/uploads/${f.filename}`,
        original_name: f.originalname,
        mime: f.mimetype,
        size: f.size
      }));

      const entry = {
        id: randomUUID(),
        uploaded_by: 'client',
        uploaded_at: new Date().toISOString(),
        title: (req.body.title || '').trim(),
        notes: (req.body.notes || '').trim(),
        files
      };

      const list = safeParse(assessment.general_uploads_json); // [] if null/invalid
      list.push(entry); // ← append, do not replace

      await dbRun(
        `UPDATE assessments SET general_uploads_json = ? WHERE id = ?`,
        [JSON.stringify(list), assessment.id]
      );

      return res.redirect('/portal/todo?saved=1');
    } catch (e) {
      console.error(e);
      return res.redirect('/portal/todo?error=1');
    }
  }
);

app.post('/portal/profile', requireAuth, csrfProtection, async (req, res) => {
  try {
    const industriesArr = Array.isArray(req.body['industries[]'])
      ? req.body['industries[]']
      : (req.body['industries[]'] ? [req.body['industries[]']] : []);

    const servicesArr = Array.isArray(req.body['services[]'])
      ? req.body['services[]']
      : (req.body['services[]'] ? [req.body['services[]']] : []);

    const existing = await dbGet(
      `SELECT id FROM assessments
         WHERE user_id = ?
         ORDER BY created_at DESC
         LIMIT 1`,
      [req.session.user.id]
    );

    const paramsCommon = [
      req.body.full_name || null,
      req.body.dob || null,
      req.body.gender || null,
      req.body.marital_status || null,
      req.body.dependents ? Number(req.body.dependents) : null,
      req.body.city || null,
      req.body.address || null,
      req.body.whatsapp || null,
      req.body.phone || null,
      req.body.education_level || null,
      req.body.field_of_study || null,
      req.body.graduation_year ? Number(req.body.graduation_year) : null,
      req.body.institution || null,
      req.body.institution_country || null,
      req.body.job_title || null,
      req.body.years_experience ? Number(req.body.years_experience) : null,
      req.body.industry || null,
      JSON.stringify(industriesArr),
      req.body.job_offer_abroad || null,
      req.body.english_test || null,
      req.body.german_test || null,
      req.body.french_test || null,
      req.body.applied_visa_before || null,
      req.body.visa_refused || null,
      req.body.relatives_abroad || null,
      req.body.studied_or_worked_abroad || null,
      req.body.traveled_outside_ghana || null,
      req.body.travel_purpose || null,
      req.body.travel_duration || null,
      req.body.travel_year ? Number(req.body.travel_year) : null,
      req.body.own_assets || null,
      req.body.proof_of_funds || null,
      JSON.stringify(servicesArr)
    ];

    if (existing) {
      // update latest assessment
      await dbRun(
        `
        UPDATE assessments SET
          full_name=?, dob=?, gender=?, marital_status=?, dependents=?, city=?, address=?, whatsapp=?, phone=?, education_level=?,
          field_of_study=?, graduation_year=?, institution=?, institution_country=?, job_title=?, years_experience=?, industry=?, industries_json=?,
          job_offer_abroad=?, english_test=?, german_test=?, french_test=?, applied_visa_before=?, visa_refused=?, relatives_abroad=?, studied_or_worked_abroad=?,
          traveled_outside_ghana=?, travel_purpose=?, travel_duration=?, travel_year=?, own_assets=?, proof_of_funds=?, services_json=?
        WHERE id=? AND user_id=?`,
        [...paramsCommon, existing.id, req.session.user.id]
      );
    } else {
      // no record yet → create a new one (keeps paid=0; user already has some paid row to be in portal)
      await dbRun(
        `
        INSERT INTO assessments (
          user_id, full_name, dob, gender, marital_status, dependents, city, address,
          whatsapp, phone, education_level, field_of_study, graduation_year, institution,
          institution_country, job_title, years_experience, industry, industries_json,
          job_offer_abroad, english_test, german_test, french_test, applied_visa_before, visa_refused,
          relatives_abroad, studied_or_worked_abroad, traveled_outside_ghana, travel_purpose,
          travel_duration, travel_year, own_assets, proof_of_funds, services_json, paid
        ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,0)
        `,
        [req.session.user.id, ...paramsCommon]
      );
    }

    return res.redirect('/portal/profile?saved=1');
  } catch (e) {
    console.error(e);
    return res.redirect('/portal/profile?error=1');
  }
});

// ADMIN: Create a payment request (append to assessments.payment_requests)
app.post(
  '/admin/payment_request',
  requireAdmin,
  upload.none(),       // parse multipart form with no files
  csrfProtection,      // run CSRF AFTER multer
  async (req, res) => {
    try {
      const { client_assessment_id, payment_link, payment_notes } = req.body;

      if (!client_assessment_id) {
        return res.redirect('/admin/requests?error=select_client');
      }
      if (!payment_link || !payment_link.trim()) {
        return res.redirect('/admin/requests?error=invalid_link');
      }

      // verify assessment exists (and is paid, if you want to keep that restriction)
      const a = await dbGet(
        `SELECT id, payment_requests FROM assessments WHERE id = ?`,
        [Number(client_assessment_id)]
      );
      if (!a) {
        return res.redirect('/admin/requests?error=not_found');
      }

      // build the new payment request object
      const newPayment = {
        id: randomUUID(),
        created_at: new Date().toISOString(),
        link: payment_link.trim(),
        notes: (payment_notes || '').trim(),
        status: 'open' // you can use this later if you want to track states
      };

      // append (not replace)
      const existing = (() => { try { return JSON.parse(a.payment_requests || '[]'); } catch { return []; } })();
      existing.push(newPayment);

      await dbRun(
        `UPDATE assessments SET payment_requests = ? WHERE id = ?`,
        [JSON.stringify(existing), a.id]
      );

      // reuse the existing toast ("Request sent to the client.")
      return res.redirect('/admin/requests?saved=1');
    } catch (e) {
      console.error(e);
      return res.redirect('/admin/requests?error=1');
    }
  }
);


// Minimal admin dashboard (placeholder)
app.get('/admin', requireAdmin, (req, res) => {
  res.render('admin/dashboard', { adminEmail: ADMIN_EMAIL });
});

// ---------- CLIENT PORTAL: TODO (upload form placeholder) ----------
app.get('/portal/todo', requireAuth, async (req, res) => {
  // Only paid users can access the portal
  const hasPaid = await dbGet(
    `SELECT 1 FROM assessments WHERE user_id = ? AND paid = 1 LIMIT 1`,
    [req.session.user.id]
  );
  if (!hasPaid) return res.redirect('/assessment?need_payment=1');

  return res.render('portal/todo', {
    user: req.session.user,
    csrfToken: req.csrfToken()
  });
});

// ---------- CLIENT PORTAL: PROFILE (view + save) ----------
app.get('/portal/profile', requireAuth, async (req, res) => {
  // must be a paid client to use the portal
  const hasPaid = await dbGet(
    `SELECT 1 FROM assessments WHERE user_id = ? AND paid = 1 LIMIT 1`,
    [req.session.user.id]
  );
  if (!hasPaid) return res.redirect('/assessment?need_payment=1');

  // load latest assessment for this user (to prefill)
  const r = await dbGet(
    `SELECT * FROM assessments
       WHERE user_id = ?
       ORDER BY created_at DESC
       LIMIT 1`,
    [req.session.user.id]
  );

  const industries = r ? safeParse(r.industries_json) : [];
  const services   = r ? safeParse(r.services_json)   : [];

  res.render('portal/profile', {
    user: req.session.user,
    csrfToken: req.csrfToken(),
    r, industries, services
  });
});

// ---------- CLIENT PORTAL: COMPLETED ASSESSMENT (view page) ----------
app.get('/portal/completed', requireAuth, async (req, res) => {
  // must be a paid client to use the portal
  const hasPaid = await dbGet(
    `SELECT 1 FROM assessments WHERE user_id = ? AND paid = 1 LIMIT 1`,
    [req.session.user.id]
  );
  if (!hasPaid) return res.redirect('/assessment?need_payment=1');

  // latest assessment for this user that has a completed doc
  const r = await dbGet(
    `SELECT id, completed_assessment_path
       FROM assessments
      WHERE user_id = ? AND completed_assessment_path IS NOT NULL
      ORDER BY created_at DESC
      LIMIT 1`,
    [req.session.user.id]
  );

  res.render('portal/completed', {
    user: req.session.user,
    filePath: r?.completed_assessment_path || null
  });
});

// Download the completed assessment file
app.get('/portal/completed/download', requireAuth, async (req, res) => {
  try {
    const r = await dbGet(
      `SELECT completed_assessment_path
         FROM assessments
        WHERE user_id = ? AND completed_assessment_path IS NOT NULL
        ORDER BY created_at DESC
        LIMIT 1`,
      [req.session.user.id]
    );
    if (!r?.completed_assessment_path) {
      return res.status(404).send('No completed assessment available.');
    }

    // Map web path (/uploads/xyz.pdf) to absolute file on disk
    const fileName = path.basename(r.completed_assessment_path);
    const absPath = path.join(uploadDir, fileName);

    if (!fs.existsSync(absPath)) {
      return res.status(404).send('File not found on server.');
    }

    // Prompt download with a friendly filename
    return res.download(absPath, 'Completed-Assessment.pdf');
  } catch (e) {
    console.error(e);
    return res.status(500).send('Could not download file.');
  }
});

// ---------- CLIENT PORTAL: COMPLETED ASSESSMENT (view page) ----------
app.get('/portal/agreement', requireAuth, async (req, res) => {
  // must be a paid client to use the portal
  const hasPaid = await dbGet(
    `SELECT 1 FROM assessments WHERE user_id = ? AND paid = 1 LIMIT 1`,
    [req.session.user.id]
  );
  if (!hasPaid) return res.redirect('/assessment?need_payment=1');

  // latest assessment for this user that has a completed doc
  const r = await dbGet(
    `SELECT id, agreement_path
       FROM assessments
      WHERE user_id = ? AND agreement_path IS NOT NULL
      ORDER BY created_at DESC
      LIMIT 1`,
    [req.session.user.id]
  );

  res.render('portal/agreement', {
    user: req.session.user,
    filePath: r?.agreement_path || null
  });
});

// Download the completed assessment file
app.get('/portal/agreement/download', requireAuth, async (req, res) => {
  try {
    const r = await dbGet(
      `SELECT agreement_path
         FROM assessments
        WHERE user_id = ? AND agreement_path IS NOT NULL
        ORDER BY created_at DESC
        LIMIT 1`,
      [req.session.user.id]
    );
    if (!r?.agreement_path) {
      return res.status(404).send('No agreement available.');
    }

    // Map web path (/uploads/xyz.pdf) to absolute file on disk
    const fileName = path.basename(r.agreement_path);
    const absPath = path.join(uploadDir, fileName);

    if (!fs.existsSync(absPath)) {
      return res.status(404).send('File not found on server.');
    }

    // Prompt download with a friendly filename
    return res.download(absPath, 'Agreement.pdf');
  } catch (e) {
    console.error(e);
    return res.status(500).send('Could not download file.');
  }
});

// ---------- CLIENT PORTAL: PAYMENTS (read-only list) ----------
app.get('/portal/payments', requireAuth, async (req, res) => {
  // only paid users can access the portal
  const hasPaid = await dbGet(
    `SELECT 1 FROM assessments WHERE user_id = ? AND paid = 1 LIMIT 1`,
    [req.session.user.id]
  );
  if (!hasPaid) return res.redirect('/assessment?need_payment=1');

  // gather all payment requests across this user's assessments
  const rows = await dbAll(
    `SELECT id, created_at, payment_requests
       FROM assessments
      WHERE user_id = ?
      ORDER BY created_at DESC`,
    [req.session.user.id]
  );

  const items = [];
  for (const r of rows) {
    let list = [];
    try { list = JSON.parse(r.payment_requests || '[]'); } catch { list = []; }
    if (Array.isArray(list)) {
      for (const it of list) {
        items.push({
          ...it,
          assessment_id: r.id,
          assessment_created_at: r.created_at
        });
      }
    }
  }

  // newest first
  items.sort((a, b) => {
    const at = new Date(a.created_at || a.assessment_created_at).getTime();
    const bt = new Date(b.created_at || b.assessment_created_at).getTime();
    return bt - at;
    });

  res.render('portal/payments', {
    user: req.session.user,
    items
  });
});

// ADMIN: Single client detail (target for "View" button)
app.get('/admin/clients/:id', requireAdmin, async (req, res) => {
  try {
    const id = Number(req.params.id);
    if (!Number.isInteger(id)) return res.status(400).send('Invalid client id');

    const r = await dbGet(
      `
      SELECT
        a.*,
        u.email AS email_by_user_id,
        COALESCE(
          u.email,
          (SELECT email FROM users WHERE LOWER(TRIM(full_name)) = LOWER(TRIM(a.full_name)) LIMIT 1)
        ) AS matched_email
      FROM assessments a
      LEFT JOIN users u ON u.id = a.user_id
      WHERE a.id = ?
      `,
      [id]
    );

    if (!r) return res.status(404).send('Client not found');

    // Parse JSON-ish columns safely (helpers already in your file)
    const services         = safeParse(r.services_json);
    const industries       = safeParse(r.industries_json);
    const requests         = safeParse(r.requests_json);
    const generalUploads   = safeParse(r.general_uploads_json);    // may be null → []
    const paymentRequests  = safeParse(r.payment_requests_json);   // may be null → []

    // Render the detail page
    res.render('admin/client_detail', {
      csrfToken: req.csrfToken(),
      r,
      services,
      industries,
      requests,
      generalUploads,
      paymentRequests
    });
  } catch (e) {
    console.error(e);
    res.status(500).send('Server error loading client');
  }
});


// --- Static assets from /public (CSS/JS/images/fonts) ---
app.use(express.static(path.join(__dirname, 'public')));


const PORT = process.env.PORT || 3000;
app.listen(PORT, '0.0.0.0', () => {
  console.log(`AveInk server running on port ${PORT}`);
});




