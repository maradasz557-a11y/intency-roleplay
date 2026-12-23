const express = require('express');
const session = require('express-session');
const SQLiteStoreFactory = require('better-sqlite3');
const bcrypt = require('bcryptjs');
const helmet = require('helmet');
const rateLimit = require('express-rate-limit');
const path = require('path');

const app = express();
const db = new SQLiteStoreFactory(path.join(__dirname, 'players.sqlite'));
db.pragma('journal_mode = WAL');

db.exec(`
  CREATE TABLE IF NOT EXISTS players (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    nick TEXT NOT NULL COLLATE NOCASE UNIQUE,
    password_hash TEXT NOT NULL,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
  );

  CREATE TABLE IF NOT EXISTS staff_users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT NOT NULL COLLATE NOCASE UNIQUE,
    password_hash TEXT NOT NULL,
    role TEXT NOT NULL CHECK (role IN ('founder', 'admin', 'recruiter')),
    active INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
  );

  CREATE TABLE IF NOT EXISTS staff_applications (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    age INTEGER NOT NULL,
    discord TEXT NOT NULL,
    nick TEXT NOT NULL,
    availability TEXT NOT NULL,
    experience TEXT NOT NULL,
    motivation TEXT NOT NULL,
    scenario TEXT NOT NULL,
    about TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'Pendente'
      CHECK (status IN ('Pendente', 'Aprovado', 'Reprovado')),
    reviewed_by INTEGER,
    reviewed_at TEXT,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (reviewed_by) REFERENCES staff_users(id)
  );
`);

app.set('trust proxy', 1);
app.use(helmet({ contentSecurityPolicy: false }));
app.use(express.json({ limit: '20kb' }));

const isProduction = process.env.NODE_ENV === 'production';
const sessionSecret = process.env.SESSION_SECRET;

if (isProduction && (!sessionSecret || sessionSecret.length < 32)) {
  throw new Error('Configure SESSION_SECRET na Railway com pelo menos 32 caracteres aleatórios.');
}

app.use(session({
  name: 'intency.sid',
  secret: sessionSecret || 'DEV-ONLY-change-this-secret-before-deploying-123456789',
  resave: false,
  saveUninitialized: false,
  cookie: {
    httpOnly: true,
    sameSite: 'lax',
    secure: isProduction,
    maxAge: 8 * 60 * 60 * 1000
  }
}));

const authLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 10,
  standardHeaders: true,
  legacyHeaders: false
});

const validNick = value =>
  typeof value === 'string' && /^[A-Za-z0-9_]{3,24}$/.test(value);

const validPassword = value =>
  typeof value === 'string' && value.length >= 8 && value.length <= 72;

const validStaffUsername = value =>
  typeof value === 'string' && /^[A-Za-z0-9_.-]{3,30}$/.test(value);

const cleanText = (value, max) =>
  typeof value === 'string' ? value.trim().slice(0, max) : '';

function requirePlayer(req, res, next) {
  if (!req.session.player) {
    return res.status(401).json({ error: 'Faça login como jogador.' });
  }
  next();
}

function requireStaff(req, res, next) {
  if (!req.session.staff) {
    return res.status(401).json({ error: 'Faça login na área STAFF.' });
  }

  const current = db.prepare(
    'SELECT id, username, role, active FROM staff_users WHERE id = ?'
  ).get(req.session.staff.id);

  if (!current || current.active !== 1) {
    delete req.session.staff;
    return res.status(401).json({ error: 'Conta STAFF inativa ou inexistente.' });
  }

  req.staff = current;
  next();
}

function requireRoles(...roles) {
  return (req, res, next) => {
    if (!req.staff || !roles.includes(req.staff.role)) {
      return res.status(403).json({ error: 'Você não tem permissão para esta ação.' });
    }
    next();
  };
}

// Cria a conta inicial do fundador usando variáveis de ambiente da Railway.
// Não coloque a senha do fundador diretamente neste arquivo.
async function ensureFounderAccount() {
  const username = process.env.FOUNDER_USERNAME;
  const password = process.env.FOUNDER_PASSWORD;

  if (!username || !password) {
    console.warn('FUNDADOR não inicializado: configure FOUNDER_USERNAME e FOUNDER_PASSWORD na Railway.');
    return;
  }

  if (!validStaffUsername(username) || password.length < 12 || password.length > 72) {
    throw new Error('Credenciais iniciais inválidas. Use usuário válido e senha de 12 a 72 caracteres.');
  }

  const existingFounder = db.prepare(
    "SELECT id FROM staff_users WHERE role = 'founder' LIMIT 1"
  ).get();

  if (!existingFounder) {
    const hash = await bcrypt.hash(password, 12);
    db.prepare(
      "INSERT INTO staff_users (username, password_hash, role) VALUES (?, ?, 'founder')"
    ).run(username, hash);
    console.log('Conta inicial do FUNDADOR criada.');
  }
}

// Cadastro e login dos jogadores (mantidos separados da STAFF).
app.post('/api/register', authLimiter, async (req, res) => {
  const { nick, password } = req.body || {};

  if (!validNick(nick) || !validPassword(password)) {
    return res.status(400).json({ error: 'Nick inválido ou senha fora do tamanho permitido.' });
  }

  try {
    const hash = await bcrypt.hash(password, 12);
    const result = db.prepare(
      'INSERT INTO players (nick, password_hash) VALUES (?, ?)'
    ).run(nick, hash);

    req.session.regenerate(err => {
      if (err) return res.status(500).json({ error: 'Não foi possível iniciar a sessão.' });
      req.session.player = { id: Number(result.lastInsertRowid), nick };
      req.session.save(() => res.status(201).json({ user: req.session.player }));
    });
  } catch (error) {
    if (String(error.code).includes('SQLITE_CONSTRAINT')) {
      return res.status(409).json({ error: 'Este nick já está cadastrado.' });
    }
    return res.status(500).json({ error: 'Erro ao criar conta.' });
  }
});

app.post('/api/login', authLimiter, async (req, res) => {
  const { nick, password } = req.body || {};

  if (!validNick(nick) || !validPassword(password)) {
    return res.status(400).json({ error: 'Nick ou senha inválidos.' });
  }

  const player = db.prepare(
    'SELECT id, nick, password_hash FROM players WHERE nick = ? COLLATE NOCASE'
  ).get(nick);

  if (!player || !(await bcrypt.compare(password, player.password_hash))) {
    return res.status(401).json({ error: 'Nick ou senha incorretos.' });
  }

  req.session.regenerate(err => {
    if (err) return res.status(500).json({ error: 'Não foi possível iniciar a sessão.' });
    req.session.player = { id: player.id, nick: player.nick };
    req.session.save(() => res.json({ user: req.session.player }));
  });
});

app.get('/api/me', (req, res) => {
  res.json({ user: req.session.player || null });
});

app.post('/api/logout', (req, res) => {
  delete req.session.player;
  req.session.save(() => res.json({ ok: true }));
});

// Login exclusivo da STAFF.
app.post('/api/staff/login', authLimiter, async (req, res) => {
  const { username, password } = req.body || {};

  if (!validStaffUsername(username) || !validPassword(password)) {
    return res.status(400).json({ error: 'Usuário ou senha inválidos.' });
  }

  const staff = db.prepare(
    'SELECT id, username, password_hash, role, active FROM staff_users WHERE username = ? COLLATE NOCASE'
  ).get(username);

  if (!staff || staff.active !== 1 || !(await bcrypt.compare(password, staff.password_hash))) {
    return res.status(401).json({ error: 'Credenciais da STAFF incorretas.' });
  }

  req.session.regenerate(err => {
    if (err) return res.status(500).json({ error: 'Não foi possível iniciar a sessão.' });
    req.session.staff = { id: staff.id, username: staff.username, role: staff.role };
    req.session.save(() => res.json({ staff: req.session.staff }));
  });
});

app.get('/api/staff/me', requireStaff, (req, res) => {
  res.json({ staff: { id: req.staff.id, username: req.staff.username, role: req.staff.role } });
});

app.post('/api/staff/logout', requireStaff, (req, res) => {
  delete req.session.staff;
  req.session.save(() => res.json({ ok: true }));
});

// Somente o FUNDADOR pode criar, listar, ativar ou desativar contas da STAFF.
app.get('/api/staff/users', requireStaff, requireRoles('founder'), (req, res) => {
  const users = db.prepare(
    'SELECT id, username, role, active, created_at FROM staff_users ORDER BY id'
  ).all();
  res.json({ users });
});

app.post('/api/staff/users', requireStaff, requireRoles('founder'), async (req, res) => {
  const { username, password, role } = req.body || {};

  if (!validStaffUsername(username) || !validPassword(password)) {
    return res.status(400).json({ error: 'Usuário inválido ou senha deve ter de 8 a 72 caracteres.' });
  }

  if (!['admin', 'recruiter'].includes(role)) {
    return res.status(400).json({ error: 'O fundador só pode criar contas ADMINISTRADOR ou RECRUTADOR.' });
  }

  try {
    const hash = await bcrypt.hash(password, 12);
    const result = db.prepare(
      'INSERT INTO staff_users (username, password_hash, role) VALUES (?, ?, ?)'
    ).run(username, hash, role);

    res.status(201).json({
      user: { id: Number(result.lastInsertRowid), username, role, active: 1 }
    });
  } catch (error) {
    if (String(error.code).includes('SQLITE_CONSTRAINT')) {
      return res.status(409).json({ error: 'Este usuário já existe.' });
    }
    res.status(500).json({ error: 'Não foi possível criar a conta.' });
  }
});

app.patch('/api/staff/users/:id/active', requireStaff, requireRoles('founder'), (req, res) => {
  const id = Number(req.params.id);
  const { active } = req.body || {};

  if (!Number.isInteger(id) || id < 1 || typeof active !== 'boolean') {
    return res.status(400).json({ error: 'Dados inválidos.' });
  }

  const target = db.prepare('SELECT id, role FROM staff_users WHERE id = ?').get(id);
  if (!target) return res.status(404).json({ error: 'Conta não encontrada.' });
  if (target.role === 'founder') {
    return res.status(403).json({ error: 'A conta do FUNDADOR não pode ser desativada por esta função.' });
  }

  db.prepare('UPDATE staff_users SET active = ? WHERE id = ?').run(active ? 1 : 0, id);
  res.json({ ok: true });
});

// Formulário público de alistamento STAFF.
app.post('/api/staff/applications', authLimiter, (req, res) => {
  const body = req.body || {};
  const name = cleanText(body.name, 70);
  const age = Number(body.age);
  const discord = cleanText(body.discord, 60);
  const nick = cleanText(body.nick, 40);
  const availability = cleanText(body.hours || body.availability, 40);
  const experience = cleanText(body.experience, 20);
  const motivation = cleanText(body.why || body.motivation, 1000);
  const scenario = cleanText(body.scenario, 1000);
  const about = cleanText(body.about, 1000);

  if (!name || !Number.isInteger(age) || age < 13 || age > 99 ||
      !discord || !nick || !availability || !['Sim', 'Não'].includes(experience) ||
      !motivation || !scenario || !about) {
    return res.status(400).json({ error: 'Preencha corretamente todos os campos obrigatórios.' });
  }

  const result = db.prepare(`
    INSERT INTO staff_applications
      (name, age, discord, nick, availability, experience, motivation, scenario, about)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
  `).run(name, age, discord, nick, availability, experience, motivation, scenario, about);

  res.status(201).json({ ok: true, applicationId: Number(result.lastInsertRowid) });
});

// ADMINISTRADOR pode consultar e decidir; RECRUTADOR pode apenas consultar.
app.get('/api/staff/applications', requireStaff, requireRoles('founder', 'admin', 'recruiter'), (req, res) => {
  const applications = db.prepare(`
    SELECT id, name, age, discord, nick, availability, experience,
           motivation, scenario, about, status, created_at, reviewed_at
    FROM staff_applications
    ORDER BY id DESC
  `).all();

  res.json({ applications });
});

app.patch('/api/staff/applications/:id/status', requireStaff, requireRoles('founder', 'admin'), (req, res) => {
  const id = Number(req.params.id);
  const { status } = req.body || {};

  if (!Number.isInteger(id) || id < 1 ||
      !['Pendente', 'Aprovado', 'Reprovado'].includes(status)) {
    return res.status(400).json({ error: 'Identificador ou status inválido.' });
  }

  const result = db.prepare(`
    UPDATE staff_applications
    SET status = ?, reviewed_by = ?, reviewed_at = CURRENT_TIMESTAMP
    WHERE id = ?
  `).run(status, req.staff.id, id);

  if (!result.changes) return res.status(404).json({ error: 'Inscrição não encontrada.' });
  res.json({ ok: true });
});

app.use(express.static(__dirname));
app.get('*', (req, res) => res.sendFile(path.join(__dirname, 'index.html')));

const port = process.env.PORT || 3000;

ensureFounderAccount()
  .then(() => app.listen(port, () => {
    console.log(`INTENCY ROLEPLAY online na porta ${port}`);
  }))
  .catch(error => {
    console.error('Falha ao iniciar o servidor:', error);
    process.exit(1);
  });
