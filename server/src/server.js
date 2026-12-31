import express from 'express';
import cors from 'cors';
import helmet from 'helmet';
import rateLimit from 'express-rate-limit';
import dotenv from 'dotenv';
import db from './db.js';
import { issueToken, verifyToken, comparePassword, createUser, findUserByUsername, findUserByEmail, getUserById, hashPassword } from './auth.js';

dotenv.config();
const app = express();
const PORT = Number(process.env.PORT || 4000);
const isProduction = process.env.NODE_ENV === 'production';
const HOST = process.env.HOST || (isProduction ? '0.0.0.0' : '127.0.0.1');

app.disable('x-powered-by');
app.set('trust proxy', 1);

app.use(helmet({ crossOriginResourcePolicy: false }));

const allowedOrigins = new Set(
  [process.env.CLIENT_URL, process.env.ALLOWED_ORIGINS]
    .filter(Boolean)
    .flatMap((value) => String(value).split(','))
    .map((value) => value.trim())
    .filter(Boolean)
);

if (isProduction && [...allowedOrigins].some((origin) => {
  try { return new URL(origin).protocol !== 'https:'; } catch { return true; }
})) {
  throw new Error('Production CLIENT_URL and ALLOWED_ORIGINS must use HTTPS');
}

const isLocalOrigin = (origin) => /^http:\/\/(localhost|127\.0\.0\.1)(:\d+)?$/.test(origin);

app.use(cors({
  origin: (origin, callback) => {
    if (!origin) return callback(null, true);
    if (allowedOrigins.has(origin) || (!isProduction && isLocalOrigin(origin))) return callback(null, true);
    return callback(null, false);
  },
  credentials: true
}));
app.use('/api', (req, res, next) => {
  res.set('Cache-Control', 'no-store');
  res.set('Pragma', 'no-cache');
  next();
});

const apiLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 600,
  standardHeaders: true,
  legacyHeaders: false,
  message: { success: false, message: 'طلبات كثيرة، حاول بعد قليل.' }
});
app.use('/api', apiLimiter);
app.use(express.json({ limit: '1mb' }));

const authLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 120,
  standardHeaders: true,
  legacyHeaders: false,
  message: { success: false, message: 'طلبات كثيرة، حاول بعد قليل.' }
});

const loginLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 15,
  skipSuccessfulRequests: true,
  standardHeaders: true,
  legacyHeaders: false,
  message: { success: false, message: 'محاولات دخول كثيرة، حاول بعد 15 دقيقة.' }
});

const LOGIN_FAILURE_LIMIT = 5;
const LOGIN_FAILURE_WINDOW_MS = 15 * 60 * 1000;
const LOGIN_LOCKOUT_MS = 15 * 60 * 1000;

function isLoginLocked(userId, now = Date.now()) {
  const state = db.prepare('SELECT locked_until FROM login_attempts WHERE user_id = ?').get(userId);
  return Number(state?.locked_until || 0) > now;
}

function recordLoginFailure(userId, now = Date.now()) {
  const state = db.prepare('SELECT failed_attempts, window_started_at FROM login_attempts WHERE user_id = ?').get(userId);
  const startedAt = Number(state?.window_started_at || 0);
  const isInWindow = Boolean(state) && now >= startedAt && now - startedAt < LOGIN_FAILURE_WINDOW_MS;
  const failedAttempts = isInWindow ? Number(state.failed_attempts) + 1 : 1;
  const windowStartedAt = isInWindow ? startedAt : now;
  const lockedUntil = failedAttempts >= LOGIN_FAILURE_LIMIT ? now + LOGIN_LOCKOUT_MS : 0;

  if (state) {
    db.prepare(`
      UPDATE login_attempts
      SET failed_attempts = ?, window_started_at = ?, locked_until = ?
      WHERE user_id = ?
    `).run(failedAttempts, windowStartedAt, lockedUntil, userId);
  } else {
    db.prepare(`
      INSERT INTO login_attempts (user_id, failed_attempts, window_started_at, locked_until)
      VALUES (?, ?, ?, ?)
    `).run(userId, failedAttempts, windowStartedAt, lockedUntil);
  }

  db.save();
}

function clearLoginFailures(userId) {
  const result = db.prepare('DELETE FROM login_attempts WHERE user_id = ?').run(userId);
  if (result.changes) db.save();
}

const registerLimiter = rateLimit({
  windowMs: 60 * 60 * 1000,
  max: 5,
  standardHeaders: true,
  legacyHeaders: false,
  message: { success: false, message: 'تم إنشاء عدة حسابات من هذا الجهاز، حاول لاحقاً.' }
});

function validatePassword(password) {
  if (typeof password !== 'string') return 'كلمة المرور غير صالحة';
  if (password.length < 12) return 'كلمة المرور يجب أن تكون 12 حرفاً على الأقل';
  if (password.length > 128) return 'كلمة المرور طويلة جداً';
  if (!/[A-Za-z]/.test(password) || !/[0-9]/.test(password)) {
    return 'كلمة المرور يجب أن تحتوي حرفاً ورقماً على الأقل';
  }
  return null;
}

function dbAll(sql, params = []) {
  return db.prepare(sql).all(...params);
}

const PHOTO_TYPES = new Set(['image/jpeg', 'image/png', 'image/webp']);

function normalizePhoto(photo) {
  if (typeof photo !== 'string') return '';
  const match = /^data:([a-z/+.-]+);base64,/i.exec(photo.slice(0, 60));
  if (!match || !PHOTO_TYPES.has(match[1].toLowerCase())) return '';
  if (photo.length > 800000) return '';
  return photo;
}

function validatePostMedia(mediaType, mediaUrl) {
  if (!['text', 'image', 'video'].includes(mediaType)) return 'Media type is invalid';
  if (mediaType === 'text' || !mediaUrl) return null;
  if (typeof mediaUrl !== 'string' || mediaUrl.length > 2048) return 'Media URL is invalid';
  try {
    const parsed = new URL(mediaUrl);
    const hostname = parsed.hostname.toLowerCase().replace(/\.$/, '');
    const isIpAddress = /^\d{1,3}(\.\d{1,3}){3}$/.test(hostname) || hostname.includes(':');
    if (parsed.protocol !== 'https:' || parsed.username || parsed.password || isIpAddress ||
        hostname === 'localhost' || hostname.endsWith('.localhost') || hostname.endsWith('.local') || hostname.endsWith('.internal')) {
      return 'Media URL must be a public HTTPS address';
    }
  } catch {
    return 'Media URL is invalid';
  }
  return null;
}

function getAuthUser(req) {
  const authHeader = req.headers.authorization || '';
  if (!authHeader.startsWith('Bearer ')) return null;
  const token = authHeader.replace('Bearer ', '');
  try {
    const payload = verifyToken(token);
    return getUserById(payload.id);
  } catch {
    return null;
  }
}

function requireAuth(req, res, next) {
  const user = getAuthUser(req);
  if (!user) {
    return res.status(401).json({ success: false, message: 'يرجى تسجيل الدخول للمتابعة' });
  }
  req.user = user;
  next();
}

function requireRole(...roles) {
  return (req, res, next) => {
    if (!req.user || !roles.includes(req.user.role)) {
      return res.status(403).json({ success: false, message: 'ليست لديك صلاحية لتنفيذ هذا الإجراء' });
    }
    next();
  };
}

app.get('/api/health', (req, res) => {
  res.json({ success: true, message: 'الخادم يعمل' });
});

app.post('/api/auth/register', registerLimiter, (req, res) => {
  const {
    name,
    username,
    email,
    password,
    grade_level,
    mother_name,
    birth_date,
    gender,
    national_id,
    id_issue_country,
    id_issue_authority,
    id_issue_date,
    nationality,
    mother_tongue,
    blood_type,
    religion,
    phone,
    study_language,
    section,
    photo,
    special_needs,
    city,
    district,
    neighborhood,
    alley,
    landmark,
    living_standard,
    social_welfare,
    notes
  } = req.body || {};
  const cleanName = String(name || '').trim();
  const cleanUsername = String(username || '').trim();
  const cleanEmail = String(email || '').trim().toLowerCase();

  if (!cleanName || !cleanUsername || !cleanEmail || !password) {
    return res.status(400).json({ success: false, message: 'الاسم واسم المستخدم والبريد وكلمة المرور مطلوبة' });
  }
  const nameParts = cleanName.split(/\s+/u);
  if (nameParts.length < 3 || nameParts.length > 4 || nameParts.some((part) => !/^[\p{L}\p{M}'’-]+$/u.test(part))) {
    return res.status(400).json({ success: false, message: 'اكتب الاسم الثلاثي أو الرباعي باستخدام الحروف فقط' });
  }
  if (!/^[\p{L}\p{N}_.-]{3,32}$/u.test(cleanUsername)) {
    return res.status(400).json({ success: false, message: 'اسم المستخدم يجب أن يكون بين 3 و32 حرفاً بدون مسافات' });
  }
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(cleanEmail)) {
    return res.status(400).json({ success: false, message: 'البريد الإلكتروني غير صالح' });
  }
  const passwordError = validatePassword(password);
  if (passwordError) {
    return res.status(400).json({ success: false, message: passwordError });
  }
  if (findUserByUsername(cleanUsername) || findUserByEmail(cleanEmail)) {
    return res.status(409).json({ success: false, message: 'اسم المستخدم أو البريد الإلكتروني مستخدم مسبقاً' });
  }
  if (national_id && db.prepare('SELECT id FROM students WHERE national_id = ?').get(national_id)) {
    return res.status(409).json({ success: false, message: 'رقم البطاقة الوطنية الموحدة مسجل مسبقاً' });
  }

  const user = createUser({ name: cleanName, username: cleanUsername, email: cleanEmail, password, role: 'student' });
  db.prepare(`
    INSERT INTO students (
      name, grade_level, guardian_name, guardian_phone, status, user_id,
      mother_name, birth_date, gender, national_id, id_issue_country, id_issue_authority, id_issue_date,
      nationality, mother_tongue, blood_type, religion, phone, study_language, section, photo,
      special_needs, city, district, neighborhood, alley, landmark, living_standard, social_welfare, notes
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
  `).run(
    cleanName,
    grade_level || 'غير محدد',
    '',
    '',
    'pending',
    user.id,
    mother_name || '',
    birth_date || '',
    gender || '',
    national_id || '',
    id_issue_country || '',
    id_issue_authority || '',
    id_issue_date || '',
    nationality || '',
    mother_tongue || '',
    blood_type || '',
    religion || '',
    phone || '',
    study_language || '',
    section || '',
    normalizePhoto(photo),
    special_needs || '',
    city || '',
    district || '',
    neighborhood || '',
    alley || '',
    landmark || '',
    living_standard || '',
    social_welfare || '',
    notes || ''
  );
  db.save();
  const token = issueToken(user);
  return res.status(201).json({ success: true, token, user });
});

app.post('/api/auth/login', loginLimiter, (req, res) => {
  const { username, password } = req.body || {};
  const identifier = String(username || '').trim();
  if (!identifier || typeof password !== 'string' || !password) {
    return res.status(400).json({ success: false, message: 'اسم المستخدم وكلمة المرور مطلوبان' });
  }

  let user = findUserByUsername(identifier);
  if (!user && identifier.includes('@')) {
    user = findUserByEmail(identifier);
  }

  if (!user || !user.password_hash) {
    return res.status(401).json({ success: false, message: 'بيانات الدخول غير صحيحة' });
  }

  const locked = isLoginLocked(user.id);
  const passwordMatches = comparePassword(password, user.password_hash);
  if (locked || !passwordMatches) {
    if (!locked) recordLoginFailure(user.id);
    return res.status(401).json({ success: false, message: 'بيانات الدخول غير صحيحة' });
  }

  clearLoginFailures(user.id);
  const token = issueToken(user);
  return res.json({ success: true, token, user: { id: user.id, name: user.name, username: user.username, email: user.email, role: user.role } });
});

app.get('/api/auth/me', requireAuth, (req, res) => {
  res.json({ success: true, user: req.user });
});

app.get('/api/dashboard/overview', requireAuth, requireRole('admin', 'teacher'), (req, res) => {
  const studentCount = db.prepare('SELECT COUNT(*) AS total FROM students').get().total;
  const staffCount = db.prepare('SELECT COUNT(*) AS total FROM staff').get().total;
  const examCount = db.prepare('SELECT COUNT(*) AS total FROM exams').get().total;
  const attendanceSnapshot = dbAll('SELECT status, COUNT(*) AS total FROM attendance GROUP BY status');
  const gradeRows = dbAll('SELECT score, max_score FROM grades');
  const avgGrade = gradeRows.length
    ? gradeRows.reduce((sum, row) => sum + (Number(row.score) / Number(row.max_score || 1)) * 100, 0) / gradeRows.length
    : 0;

  const overview = {
    studentCount,
    staffCount,
    examCount,
    attendanceSnapshot,
    avgGrade: Number(avgGrade.toFixed(1)),
    presentCount: (attendanceSnapshot.find(row => row.status === 'present') || { total: 0 }).total,
    absentCount: (attendanceSnapshot.find(row => row.status === 'absent') || { total: 0 }).total,
    lateCount: (attendanceSnapshot.find(row => row.status === 'late') || { total: 0 }).total,
    latestStudents: dbAll('SELECT id, name, grade_level, status, created_at FROM students ORDER BY created_at DESC LIMIT 5'),
    upcomingExams: dbAll('SELECT * FROM exams ORDER BY exam_date DESC LIMIT 5')
  };

  res.json({ success: true, overview });
});

app.get('/api/students', requireAuth, requireRole('admin', 'teacher'), (req, res) => {
  const rows = req.user.role === 'admin'
    ? dbAll('SELECT * FROM students ORDER BY created_at DESC')
    : dbAll(`
      SELECT id, name, grade_level, guardian_name, status, created_at,
             gender, phone, city, section, photo
      FROM students ORDER BY created_at DESC
    `);
  res.json({ success: true, students: rows });
});

app.get('/api/students/export.csv', requireAuth, requireRole('admin'), (req, res) => {
  const columns = [
    ['name', 'الاسم الكامل'],
    ['grade_level', 'الصف الدراسي'],
    ['section', 'الشعبة'],
    ['status', 'الحالة'],
    ['gender', 'الجنس'],
    ['birth_date', 'تاريخ الميلاد'],
    ['national_id', 'رقم البطاقة الوطنية'],
    ['nationality', 'الجنسية'],
    ['mother_name', 'اسم الأم'],
    ['guardian_name', 'اسم ولي الأمر'],
    ['guardian_phone', 'هاتف ولي الأمر'],
    ['phone', 'هاتف الطالب'],
    ['mother_tongue', 'اللغة الأم'],
    ['study_language', 'لغة الدراسة'],
    ['blood_type', 'فئة الدم'],
    ['religion', 'الديانة'],
    ['id_issue_country', 'بلد إصدار البطاقة'],
    ['id_issue_authority', 'جهة إصدار البطاقة'],
    ['id_issue_date', 'تاريخ إصدار البطاقة'],
    ['city', 'المدينة'],
    ['district', 'القضاء أو المنطقة'],
    ['neighborhood', 'الحي'],
    ['alley', 'الزقاق'],
    ['landmark', 'أقرب نقطة دالة'],
    ['special_needs', 'الاحتياجات الخاصة'],
    ['living_standard', 'المستوى المعيشي'],
    ['social_welfare', 'الرعاية الاجتماعية'],
    ['notes', 'ملاحظات'],
    ['created_at', 'تاريخ التسجيل']
  ];
  const students = dbAll(`SELECT ${columns.map(([key]) => key).join(', ')} FROM students ORDER BY created_at DESC`);
  const escapeCell = (value) => {
    let text = String(value ?? '');
    if (/^[\s]*[=+@\-\t\r]/u.test(text)) text = `'${text}`;
    return `"${text.replace(/"/g, '""')}"`;
  };
  const csv = [columns.map(([, label]) => escapeCell(label)).join(','), ...students.map((student) => columns.map(([key]) => escapeCell(student[key])).join(','))].join('\r\n');
  const filename = `student-registrations-${new Date().toISOString().slice(0, 10)}.csv`;
  res.set('Content-Type', 'text/csv; charset=utf-8');
  res.set('Content-Disposition', `attachment; filename="${filename}"`);
  res.send(`\uFEFF${csv}`);
});

app.post('/api/students', requireAuth, requireRole('admin', 'teacher'), (req, res) => {
  const {
    name,
    grade_level,
    guardian_name,
    guardian_phone,
    status = 'active',
    mother_name,
    birth_date,
    gender,
    national_id,
    id_issue_country,
    id_issue_authority,
    id_issue_date,
    nationality,
    mother_tongue,
    blood_type,
    religion,
    phone,
    study_language,
    section,
    photo,
    special_needs,
    city,
    district,
    neighborhood,
    alley,
    landmark,
    living_standard,
    social_welfare,
    notes
  } = req.body || {};
  if (!name) {
    return res.status(400).json({ success: false, message: 'اسم الطالب مطلوب' });
  }

  const result = db.prepare(`
    INSERT INTO students (
      name, grade_level, guardian_name, guardian_phone, status,
      mother_name, birth_date, gender, national_id, id_issue_country, id_issue_authority, id_issue_date,
      nationality, mother_tongue, blood_type, religion, phone, study_language, section, photo,
      special_needs, city, district, neighborhood, alley, landmark, living_standard, social_welfare, notes
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
  `).run(
    name,
    grade_level || 'غير محدد',
    guardian_name || '',
    guardian_phone || '',
    status,
    mother_name || '',
    birth_date || '',
    gender || '',
    national_id || '',
    id_issue_country || '',
    id_issue_authority || '',
    id_issue_date || '',
    nationality || '',
    mother_tongue || '',
    blood_type || '',
    religion || '',
    phone || '',
    study_language || '',
    section || '',
    normalizePhoto(photo),
    special_needs || '',
    city || '',
    district || '',
    neighborhood || '',
    alley || '',
    landmark || '',
    living_standard || '',
    social_welfare || '',
    notes || ''
  );

  db.save();
  const student = db.prepare('SELECT * FROM students WHERE id = ?').get(result.lastInsertRowid);
  res.status(201).json({ success: true, student });
});

app.post('/api/students/import', requireAuth, requireRole('admin', 'teacher'), (req, res) => {
  const rows = req.body?.students;
  if (!Array.isArray(rows) || rows.length === 0) {
    return res.status(400).json({ success: false, message: 'لم يتم العثور على أسماء صالحة للاستيراد' });
  }
  if (rows.length > 500) {
    return res.status(413).json({ success: false, message: 'الحد الأقصى للاستيراد هو 500 طالب في المرة الواحدة' });
  }

  const studentsToImport = rows.map((row) => ({
    name: typeof row?.name === 'string' ? row.name.trim() : '',
    gradeLevel: typeof row?.grade_level === 'string' ? row.grade_level.trim() : '',
    guardianName: typeof row?.guardian_name === 'string' ? row.guardian_name.trim() : '',
    guardianPhone: typeof row?.guardian_phone === 'string' ? row.guardian_phone.trim() : ''
  })).filter((student) => student.name && student.name.length <= 160);

  const skipped = rows.length - studentsToImport.length;
  if (!studentsToImport.length) {
    return res.status(400).json({ success: false, message: 'تأكد من وجود عمود اسم الطالب في الملف' });
  }

  try {
    db.exec('BEGIN TRANSACTION');
    for (const student of studentsToImport) {
      db.prepare(`
        INSERT INTO students (name, grade_level, guardian_name, guardian_phone, status)
        VALUES (?, ?, ?, ?, 'active')
      `).run(student.name, student.gradeLevel || 'غير محدد', student.guardianName, student.guardianPhone);
    }
    db.exec('COMMIT');
    db.save();
  } catch (error) {
    db.exec('ROLLBACK');
    console.error('Student import failed:', error);
    return res.status(500).json({ success: false, message: 'تعذر استيراد الأسماء، لم يتم حفظ أي سجل' });
  }

  return res.status(201).json({
    success: true,
    imported: studentsToImport.length,
    skipped,
    message: `تم استيراد ${studentsToImport.length} طالب${skipped ? ` وتجاوز ${skipped} صفوف غير صالحة` : ''}`
  });
});

app.put('/api/students/:id', requireAuth, requireRole('admin', 'teacher'), (req, res) => {
  const studentId = Number(req.params.id);
  if (!Number.isSafeInteger(studentId) || studentId < 1) {
    return res.status(400).json({ success: false, message: 'رقم الطالب غير صالح' });
  }

  const existing = db.prepare('SELECT * FROM students WHERE id = ?').get(studentId);
  if (!existing) {
    return res.status(404).json({ success: false, message: 'الطالب غير موجود' });
  }

  if (!req.body || typeof req.body !== 'object' || Array.isArray(req.body)) {
    return res.status(400).json({ success: false, message: 'بيانات التعديل غير صالحة' });
  }
  const body = req.body;
  const { name, grade_level, guardian_name, guardian_phone, status } = body;
  const registrationFields = [
    'name', 'grade_level', 'guardian_name', 'guardian_phone', 'status', 'mother_name', 'birth_date',
    'gender', 'national_id', 'id_issue_country', 'id_issue_authority', 'id_issue_date', 'nationality',
    'mother_tongue', 'blood_type', 'religion', 'phone', 'study_language', 'section', 'photo',
    'special_needs', 'city', 'district', 'neighborhood', 'alley', 'landmark', 'living_standard',
    'social_welfare', 'notes'
  ];
  const allowedFields = req.user.role === 'admin'
    ? registrationFields
    : ['name', 'grade_level', 'guardian_name', 'guardian_phone', 'status'];
  if (!Object.keys(body).length || Object.keys(body).some((field) => !allowedFields.includes(field))) {
    return res.status(400).json({ success: false, message: 'الحقول المرسلة للتعديل غير صالحة' });
  }

  if (req.user.role === 'admin') {
    const maxLengths = {
      name: 160, grade_level: 100, guardian_name: 160, guardian_phone: 40, status: 20, mother_name: 160,
      birth_date: 10, gender: 20, national_id: 100, id_issue_country: 100, id_issue_authority: 160,
      id_issue_date: 10, nationality: 100, mother_tongue: 100, blood_type: 20, religion: 100,
      phone: 40, study_language: 100, section: 80, photo: 800000, special_needs: 500, city: 100,
      district: 120, neighborhood: 120, alley: 120, landmark: 200, living_standard: 40,
      social_welfare: 40, notes: 2000
    };
    const values = {};
    for (const field of registrationFields) {
      const value = body[field] === undefined ? (existing[field] ?? '') : body[field];
      if (typeof value !== 'string' && value !== null) {
        return res.status(400).json({ success: false, message: `قيمة حقل ${field} غير صالحة` });
      }
      const normalized = typeof value === 'string' ? value.trim() : '';
      if (normalized.length > maxLengths[field]) {
        return res.status(400).json({ success: false, message: 'تجاوز أحد الحقول الحد المسموح لطوله' });
      }
      values[field] = normalized;
    }
    if (!values.name || !values.grade_level) {
      return res.status(400).json({ success: false, message: 'اسم الطالب والصف مطلوبان' });
    }
    if (!['active', 'inactive', 'pending'].includes(values.status)) {
      return res.status(400).json({ success: false, message: 'حالة التسجيل غير صالحة' });
    }
    for (const field of ['birth_date', 'id_issue_date']) {
      const value = values[field];
      if (value && (!/^\d{4}-\d{2}-\d{2}$/.test(value) || Number.isNaN(Date.parse(`${value}T00:00:00.000Z`)) || new Date(`${value}T00:00:00.000Z`).toISOString().slice(0, 10) !== value)) {
        return res.status(400).json({ success: false, message: 'أحد التواريخ غير صالح' });
      }
    }
    if (values.photo) {
      const normalizedPhoto = normalizePhoto(values.photo);
      if (!normalizedPhoto) return res.status(400).json({ success: false, message: 'صيغة صورة الطالب أو حجمها غير صالح' });
      values.photo = normalizedPhoto;
    }

    try {
      db.prepare(`UPDATE students SET ${registrationFields.map((field) => `${field} = ?`).join(', ')} WHERE id = ?`)
        .run(...registrationFields.map((field) => values[field]), studentId);
      if (existing.user_id && values.name !== existing.name) {
        db.prepare("UPDATE users SET name = ? WHERE id = ? AND role = 'student'").run(values.name, existing.user_id);
      }
    } catch (error) {
      if (/UNIQUE constraint failed: students\.national_id/i.test(error.message)) {
        return res.status(409).json({ success: false, message: 'رقم البطاقة الوطنية مسجل لطالب آخر' });
      }
      console.error('Student registration update failed:', error);
      return res.status(500).json({ success: false, message: 'تعذر حفظ بيانات التسجيل' });
    }
  } else {
    if (typeof name !== 'string' || typeof grade_level !== 'string' || !name.trim() || !grade_level.trim()) {
      return res.status(400).json({ success: false, message: 'اسم الطالب والصف مطلوبان' });
    }
    if (name.trim().length > 160 || grade_level.trim().length > 100 ||
        (guardian_name != null && (typeof guardian_name !== 'string' || guardian_name.length > 160)) ||
        (guardian_phone != null && (typeof guardian_phone !== 'string' || guardian_phone.length > 40)) ||
        (status !== undefined && !['active', 'inactive', 'pending'].includes(status))) {
      return res.status(400).json({ success: false, message: 'بيانات الطالب غير صالحة' });
    }

    db.prepare(`
      UPDATE students
      SET name = ?, grade_level = ?, guardian_name = ?, guardian_phone = ?, status = ?
      WHERE id = ?
    `).run(name.trim(), grade_level.trim(), guardian_name?.trim() || '', guardian_phone?.trim() || '', status || 'active', studentId);
  }

  db.save();
  const student = req.user.role === 'admin'
    ? db.prepare('SELECT * FROM students WHERE id = ?').get(studentId)
    : db.prepare(`
      SELECT id, name, grade_level, guardian_name, status, created_at,
             gender, phone, city, section, photo
      FROM students WHERE id = ?
    `).get(studentId);
  res.json({ success: true, student });
});

app.delete('/api/students/:id', requireAuth, requireRole('admin'), (req, res) => {
  const student = db.prepare('SELECT id, user_id FROM students WHERE id = ?').get(req.params.id);
  if (!student) {
    return res.status(404).json({ success: false, message: 'الطالب غير موجود' });
  }

  db.prepare('DELETE FROM attendance WHERE student_id = ?').run(student.id);
  db.prepare('DELETE FROM grades WHERE student_id = ?').run(student.id);
  db.prepare('DELETE FROM students WHERE id = ?').run(student.id);
  if (student.user_id) {
    db.prepare('DELETE FROM login_attempts WHERE user_id = ?').run(student.user_id);
    db.prepare("DELETE FROM users WHERE id = ? AND role = 'student'").run(student.user_id);
  }

  db.save();
  res.json({ success: true, message: 'تم حذف الطالب وحسابه' });
});

app.get('/api/attendance', requireAuth, requireRole('admin', 'teacher'), (req, res) => {
  const rows = dbAll(`
    SELECT a.*, s.name AS student_name, s.grade_level
    FROM attendance a
    JOIN students s ON s.id = a.student_id
    ORDER BY a.date DESC, a.id DESC
  `);
  res.json({ success: true, attendance: rows });
});

app.post('/api/attendance', requireAuth, requireRole('admin', 'teacher'), (req, res) => {
  const { student_id, date, status, notes } = req.body || {};
  if (!student_id || !date || !status) {
    return res.status(400).json({ success: false, message: 'الطالب والتاريخ والحالة مطلوبة' });
  }

  const existing = db.prepare('SELECT * FROM attendance WHERE student_id = ? AND date = ?').get(student_id, date);
  if (existing) {
    db.prepare(`
      UPDATE attendance
      SET status = ?, notes = ?, recorded_by = ?
      WHERE id = ?
    `).run(status, notes || '', req.user.name || req.user.username, existing.id);
  } else {
    db.prepare(`
      INSERT INTO attendance (student_id, date, status, notes, recorded_by)
      VALUES (?, ?, ?, ?, ?)
    `).run(student_id, date, status, notes || '', req.user.name || req.user.username);
  }

  db.save();
  res.status(201).json({ success: true, message: 'تم تسجيل الحضور' });
});

app.get('/api/grades', requireAuth, requireRole('admin', 'teacher'), (req, res) => {
  const rows = dbAll(`
    SELECT g.*, s.name AS student_name, s.grade_level
    FROM grades g
    JOIN students s ON s.id = g.student_id
    ORDER BY g.created_at DESC
  `);
  res.json({ success: true, grades: rows });
});

app.post('/api/grades', requireAuth, requireRole('admin', 'teacher'), (req, res) => {
  const { student_id, subject, exam_name, score, max_score } = req.body || {};
  if (!student_id || !subject || !exam_name || !score || !max_score) {
    return res.status(400).json({ success: false, message: 'الطالب والمادة والامتحان والدرجة والدرجة القصوى مطلوبة' });
  }

  const result = db.prepare(`
    INSERT INTO grades (student_id, subject, exam_name, score, max_score, teacher_name)
    VALUES (?, ?, ?, ?, ?, ?)
  `).run(student_id, subject, exam_name, Number(score), Number(max_score), req.user.name || req.user.username);

  db.save();
  const grade = db.prepare('SELECT * FROM grades WHERE id = ?').get(result.lastInsertRowid);
  res.status(201).json({ success: true, grade });
});

app.get('/api/staff', requireAuth, requireRole('admin', 'teacher'), (req, res) => {
  const rows = dbAll('SELECT * FROM staff ORDER BY created_at DESC');
  res.json({ success: true, staff: rows });
});

app.post('/api/staff', requireAuth, requireRole('admin'), (req, res) => {
  const { name, role, email, phone, department } = req.body || {};
  if (!name || !role) {
    return res.status(400).json({ success: false, message: 'الاسم والدور الوظيفي مطلوبان' });
  }

  const result = db.prepare(`
    INSERT INTO staff (name, role, email, phone, department)
    VALUES (?, ?, ?, ?, ?)
  `).run(name, role, email || '', phone || '', department || '');

  db.save();
  const member = db.prepare('SELECT * FROM staff WHERE id = ?').get(result.lastInsertRowid);
  res.status(201).json({ success: true, member });
});

app.get('/api/exams', requireAuth, requireRole('admin', 'teacher'), (req, res) => {
  const rows = dbAll('SELECT * FROM exams ORDER BY exam_date DESC');
  res.json({ success: true, exams: rows });
});

app.post('/api/exams', requireAuth, requireRole('admin', 'teacher'), (req, res) => {
  const { title, subject, exam_date, duration_minutes, room } = req.body || {};
  if (!title || !subject || !exam_date) {
    return res.status(400).json({ success: false, message: 'عنوان الامتحان والمادة والتاريخ مطلوبة' });
  }

  const result = db.prepare(`
    INSERT INTO exams (title, subject, exam_date, duration_minutes, room)
    VALUES (?, ?, ?, ?, ?)
  `).run(title, subject, exam_date, Number(duration_minutes || 60), room || '');

  db.save();
  const exam = db.prepare('SELECT * FROM exams WHERE id = ?').get(result.lastInsertRowid);
  res.status(201).json({ success: true, exam });
});

app.get('/api/reports', requireAuth, requireRole('admin', 'teacher'), (req, res) => {
  const studentCount = db.prepare('SELECT COUNT(*) AS total FROM students').get().total;
  const staffCount = db.prepare('SELECT COUNT(*) AS total FROM staff').get().total;
  const attendanceRows = dbAll('SELECT status, COUNT(*) AS total FROM attendance GROUP BY status');
  const gradeRows = db.prepare('SELECT ROUND(AVG(score / max_score) * 100, 1) AS avg_score FROM grades WHERE max_score > 0').get();

  res.json({
    success: true,
    report: {
      studentCount,
      staffCount,
      attendance: attendanceRows,
      averageScore: Number(gradeRows?.avg_score || 0),
      latestDate: db.prepare('SELECT date FROM attendance ORDER BY date DESC LIMIT 1').get()?.date || null
    }
  });
});

app.get('/api/posts', requireAuth, (req, res) => {
  const canReadStaffPosts = req.user.role === 'admin' || req.user.role === 'teacher';
  const rows = dbAll(`
    SELECT * FROM posts
    WHERE visibility = 'public'
       OR (visibility = 'private' AND ?) = 1
       OR (visibility = 'teachers' AND ?) = 1
    ORDER BY created_at DESC
  `, [canReadStaffPosts ? 1 : 0, canReadStaffPosts ? 1 : 0]);

  res.json({ success: true, posts: rows });
});

app.post('/api/posts', authLimiter, requireAuth, requireRole('admin', 'teacher'), (req, res) => {
  const { title, text, mediaType, mediaUrl, visibility = 'public' } = req.body || {};
  if (typeof title !== 'string' || !title.trim() || title.length > 160 || typeof text !== 'string' || !text.trim() || text.length > 5000) {
    return res.status(400).json({ success: false, message: 'عنوان المنشور ونصه مطلوبان' });
  }
  const mediaError = validatePostMedia(mediaType || 'text', mediaUrl);
  if (mediaError || !['public', 'private', 'teachers'].includes(visibility)) {
    return res.status(400).json({ success: false, message: mediaError || 'Post visibility is invalid' });
  }

  const result = db.prepare(`
    INSERT INTO posts (title, text, media_type, media_url, visibility, author_id, author_name)
    VALUES (?, ?, ?, ?, ?, ?, ?)
  `).run(title.trim(), text.trim(), mediaType || 'text', mediaType === 'text' ? null : (mediaUrl || null), visibility, req.user.id, req.user.name);

  db.save();
  const lastId = Number(result.lastInsertRowid ?? result.lastInsertId ?? 0);
  const post = db.prepare('SELECT * FROM posts WHERE id = ?').get(lastId);
  res.status(201).json({ success: true, post });
});

app.put('/api/posts/:id', requireAuth, requireRole('admin', 'teacher'), (req, res) => {
  const post = db.prepare('SELECT * FROM posts WHERE id = ?').get(req.params.id);
  if (!post) return res.status(404).json({ success: false, message: 'المنشور غير موجود' });
  if (req.user.role !== 'admin' && req.user.id !== post.author_id) {
    return res.status(403).json({ success: false, message: 'ليست لديك صلاحية لتعديل هذا المنشور' });
  }

  const { title, text, mediaType, mediaUrl, visibility } = req.body || {};
  if (typeof title !== 'string' || !title.trim() || title.length > 160 || typeof text !== 'string' || !text.trim() || text.length > 5000) {
    return res.status(400).json({ success: false, message: 'عنوان المنشور ونصه مطلوبان' });
  }
  const nextVisibility = visibility || post.visibility;
  const nextMediaType = mediaType || 'text';
  const mediaError = validatePostMedia(nextMediaType, mediaUrl);
  if (mediaError || !['public', 'private', 'teachers'].includes(nextVisibility)) {
    return res.status(400).json({ success: false, message: mediaError || 'Post visibility is invalid' });
  }

  db.prepare(`
    UPDATE posts
    SET title = ?, text = ?, media_type = ?, media_url = ?, visibility = ?
    WHERE id = ?
  `).run(title.trim(), text.trim(), nextMediaType, nextMediaType === 'text' ? null : (mediaUrl || null), nextVisibility, req.params.id);

  db.save();
  res.json({ success: true, post: db.prepare('SELECT * FROM posts WHERE id = ?').get(req.params.id) });
});

app.delete('/api/posts/:id', requireAuth, requireRole('admin', 'teacher'), (req, res) => {
  const post = db.prepare('SELECT * FROM posts WHERE id = ?').get(req.params.id);
  if (!post) return res.status(404).json({ success: false, message: 'المنشور غير موجود' });
  if (req.user.role !== 'admin' && req.user.id !== post.author_id) {
    return res.status(403).json({ success: false, message: 'ليست لديك صلاحية لحذف هذا المنشور' });
  }

  db.prepare('DELETE FROM posts WHERE id = ?').run(req.params.id);
  db.save();
  res.json({ success: true, message: 'تم حذف المنشور' });
});

app.use((req, res) => {
  res.status(404).json({ success: false, message: 'المسار المطلوب غير موجود' });
});

app.use((error, req, res, next) => {
  if (res.headersSent) return next(error);

  const status = error?.type === 'entity.too.large'
    ? 413
    : Number(error?.statusCode || error?.status);
  const responseStatus = Number.isInteger(status) && status >= 400 && status < 500 ? status : 500;

  if (responseStatus >= 500) {
    console.error('Unhandled API error:', req.method, req.originalUrl, error);
  }

  const message = responseStatus === 413
    ? 'حجم الطلب أكبر من الحد المسموح'
    : responseStatus === 400
      ? 'الطلب غير صالح، راجع البيانات وحاول مرة أخرى'
      : responseStatus >= 500
        ? 'حدث خطأ مؤقت. حاول مرة أخرى بعد قليل'
        : 'تعذر إكمال الطلب';

  res.status(responseStatus).json({ success: false, message });
});

app.listen(PORT, HOST, () => {
  console.log(`API running on http://${HOST}:${PORT}`);
});
