require('dotenv').config();
const express = require('express');
const path = require('path');
const fs = require('fs');
const Database = require('better-sqlite3');
const bcrypt = require('bcryptjs');
const session = require('express-session');
const rateLimit = require('express-rate-limit');
const helmet = require('helmet');

const app = express();
const PORT = process.env.PORT || 3000;

const SESSION_SECRET = process.env.SESSION_SECRET || 'change_this_to_a_very_long_random_secret';
const ADMIN_USERNAME = process.env.ADMIN_USERNAME || 'dr_zeina';
// لتوليد هاش لكلمة المرور:
// node -e "console.log(require('bcryptjs').hashSync('كلمة_المرور_هنا', 12))"
const ADMIN_PASSWORD_HASH = process.env.ADMIN_PASSWORD_HASH || bcrypt.hashSync('ChangeMe123!', 12);
const ADMIN_PATH = process.env.ADMIN_PATH || '/zeina-control-99';

const TIME_SLOTS = [
  '4:00 PM', '4:30 PM', '5:00 PM', '5:30 PM', '6:00 PM',
  '6:30 PM', '7:00 PM', '7:30 PM', '8:00 PM', '8:30 PM'
];

app.set('trust proxy', 1);
app.use(helmet({ contentSecurityPolicy: false }));
app.use(express.json({ limit: '64kb' }));

// منع فهرسة لوحة الإدارة إذا تم استدعاؤها
app.use((req, res, next) => {
  if (req.path === ADMIN_PATH || req.path.startsWith('/api/admin')) {
    res.setHeader('X-Robots-Tag', 'noindex, nofollow');
    res.setHeader('Cache-Control', 'no-store');
  }
  next();
});

app.use(session({
  name: 'clinic_sid',
  secret: SESSION_SECRET,
  resave: false,
  saveUninitialized: false,
  cookie: {
    httpOnly: true,
    secure: process.env.NODE_ENV === 'production',
    sameSite: 'strict',
    maxAge: 1000 * 60 * 60 * 8
  }
}));

// إنشاء مجلد البيانات إن لم يكن موجوداً (مفيد لـ Railway Volume)
const dbDir = process.env.DB_DIR || __dirname;
fs.mkdirSync(dbDir, { recursive: true });
const db = new Database(path.join(dbDir, 'clinic.db'));

db.exec(`
  CREATE TABLE IF NOT EXISTS bookings (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    phone TEXT NOT NULL,
    date TEXT NOT NULL,
    time TEXT NOT NULL,
    service TEXT NOT NULL,
    notes TEXT DEFAULT '',
    status TEXT DEFAULT 'pending',
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP
  );
  CREATE UNIQUE INDEX IF NOT EXISTS idx_active_booking
    ON bookings(date, time)
    WHERE status != 'cancelled';

  CREATE TABLE IF NOT EXISTS blocked_slots (
    date TEXT NOT NULL,
    time TEXT NOT NULL,
    PRIMARY KEY (date, time)
  );
`);

const loginLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 5,
  standardHeaders: true,
  legacyHeaders: false,
  message: { error: 'محاولات كثيرة، انتظر 15 دقيقة وحاول مجدداً.' }
});

function requireDoctor(req, res, next) {
  if (req.session && req.session.isDoctor === true) {
    return next();
  }
  return res.status(401).json({ error: 'غير مصرح لك بالوصول' });
}

function isValidDate(date) {
  return typeof date === 'string' && /^\d{4}-\d{2}-\d{2}$/.test(date);
}

// ---------- مسارات المرضى (عامة وبدون بيانات حساسة) ----------

app.get('/api/slots', (req, res) => {
  const { date } = req.query;
  if (!isValidDate(date)) return res.status(400).json({ error: 'تاريخ غير صالح' });

  const booked = db
    .prepare("SELECT time FROM bookings WHERE date = ? AND status != 'cancelled'")
    .all(date)
    .map(r => r.time);

  const blocked = db
    .prepare('SELECT time FROM blocked_slots WHERE date = ?')
    .all(date)
    .map(r => r.time);

  res.json({ booked, blocked });
});

app.post('/api/bookings', (req, res) => {
  const { name, phone, date, time, service, notes } = req.body || {};

  if (!name || !phone || !isValidDate(date) || !TIME_SLOTS.includes(time) || !service) {
    return res.status(400).json({ error: 'يرجى إكمال جميع الحقول المطلوبة بشكل صحيح' });
  }

  // منع الحجز يوم الجمعة
  const day = new Date(`${date}T00:00:00`).getDay();
  if (day === 5) {
    return res.status(400).json({ error: 'يوم الجمعة عطلة رسمية' });
  }

  const isBlocked = db.prepare('SELECT 1 FROM blocked_slots WHERE date = ? AND time = ?').get(date, time);
  if (isBlocked) {
    return res.status(409).json({ error: 'هذا الوقت مغلق حالياً من قبل الدكتورة' });
  }

  try {
    const info = db.prepare(`
      INSERT INTO bookings (name, phone, date, time, service, notes)
      VALUES (?, ?, ?, ?, ?, ?)
    `).run(
      String(name).trim().slice(0, 120),
      String(phone).trim().slice(0, 30),
      date,
      time,
      String(service).trim().slice(0, 80),
      String(notes || '').trim().slice(0, 400)
    );

    res.status(201).json({ ok: true, id: info.lastInsertRowid });
  } catch (err) {
    if (err && (err.code === 'SQLITE_CONSTRAINT_UNIQUE' || err.code === 'SQLITE_CONSTRAINT_PRIMARYKEY')) {
      return res.status(409).json({ error: 'عذراً، هذا الوقت محجوز مسبقاً' });
    }
    res.status(500).json({ error: 'حدث خطأ في السيرفر' });
  }
});

// ---------- مسارات الدكتورة (محمية بالكامل) ----------

app.post('/api/auth/login', loginLimiter, (req, res) => {
  const { username, password } = req.body || {};
  const validUser = typeof username === 'string' && username === ADMIN_USERNAME;
  const validPass = typeof password === 'string' && bcrypt.compareSync(password, ADMIN_PASSWORD_HASH);

  if (validUser && validPass) {
    req.session.regenerate(err => {
      if (err) return res.status(500).json({ error: 'تعذر إنشاء الجلسة' });
      req.session.isDoctor = true;
      return res.json({ ok: true });
    });
    return;
  }
  return res.status(401).json({ error: 'بيانات الدخول غير صحيحة' });
});

app.post('/api/auth/logout', (req, res) => {
  req.session.destroy(() => {
    res.clearCookie('clinic_sid');
    res.json({ ok: true });
  });
});

app.get('/api/admin/bookings', requireDoctor, (req, res) => {
  const rows = db.prepare('SELECT * FROM bookings ORDER BY date DESC, time ASC, id DESC').all();
  res.json(rows);
});

app.patch('/api/admin/bookings/:id', requireDoctor, (req, res) => {
  const id = Number(req.params.id);
  const { status } = req.body || {};
  if (!Number.isInteger(id) || id <= 0) return res.status(400).json({ error: 'معرف غير صالح' });
  if (!['pending', 'done', 'cancelled'].includes(status)) {
    return res.status(400).json({ error: 'حالة غير صالحة' });
  }

  const booking = db.prepare('SELECT date, time FROM bookings WHERE id = ?').get(id);
  if (!booking) return res.status(404).json({ error: 'الحجز غير موجود' });

  // إذا أعيد تفعيل حجز كان ملغياً، تأكد من عدم وجود تعارض
  if (status !== 'cancelled') {
    const conflict = db
      .prepare("SELECT 1 FROM bookings WHERE date = ? AND time = ? AND status != 'cancelled' AND id != ?")
      .get(booking.date, booking.time, id);
    if (conflict) return res.status(409).json({ error: 'يوجد حجز نشط آخر في هذا الوقت' });
  }

  db.prepare('UPDATE bookings SET status = ? WHERE id = ?').run(status, id);
  res.json({ ok: true });
});

app.delete('/api/admin/bookings/:id', requireDoctor, (req, res) => {
  const id = Number(req.params.id);
  if (!Number.isInteger(id) || id <= 0) return res.status(400).json({ error: 'معرف غير صالح' });
  db.prepare('DELETE FROM bookings WHERE id = ?').run(id);
  res.json({ ok: true });
});

app.post('/api/admin/slots/toggle', requireDoctor, (req, res) => {
  const { date, time } = req.body || {};
  if (!isValidDate(date) || !TIME_SLOTS.includes(time)) {
    return res.status(400).json({ error: 'بيانات الوقت غير صالحة' });
  }

  const exists = db.prepare('SELECT 1 FROM blocked_slots WHERE date = ? AND time = ?').get(date, time);
  if (exists) {
    db.prepare('DELETE FROM blocked_slots WHERE date = ? AND time = ?').run(date, time);
    return res.json({ ok: true, blocked: false });
  }
  db.prepare('INSERT INTO blocked_slots (date, time) VALUES (?, ?)').run(date, time);
  return res.json({ ok: true, blocked: true });
});

// إغلاق أو فتح اليوم بالكامل بطلب واحد
app.post('/api/admin/slots/day', requireDoctor, (req, res) => {
  const { date, action } = req.body || {};
  if (!isValidDate(date) || !['close', 'open'].includes(action)) {
    return res.status(400).json({ error: 'طلب غير صالح' });
  }

  const tx = db.transaction(() => {
    if (action === 'open') {
      db.prepare('DELETE FROM blocked_slots WHERE date = ?').run(date);
    } else {
      const insert = db.prepare('INSERT OR IGNORE INTO blocked_slots (date, time) VALUES (?, ?)');
      for (const time of TIME_SLOTS) insert.run(date, time);
    }
  });
  tx();

  res.json({ ok: true });
});

// الملفات العامة للمرضى فقط (بدون كشف مجلد private)
app.use(express.static(path.join(__dirname, 'public'), { index: 'index.html' }));

// صفحة الإدارة السرية
app.get(ADMIN_PATH, (req, res) => {
  res.sendFile(path.join(__dirname, 'private', 'admin.html'));
});

app.listen(PORT, () => {
  console.log(`Server running on port ${PORT}`);
});
