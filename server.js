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
db.exec(`CREATE TABLE IF NOT EXISTS players (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  nick TEXT NOT NULL COLLATE NOCASE UNIQUE,
  password_hash TEXT NOT NULL,
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
)`);

app.set('trust proxy', 1);
app.use(helmet({ contentSecurityPolicy: false }));
app.use(express.json({limit:'10kb'}));
app.use(session({
  name: 'intency.sid',
  secret: process.env.SESSION_SECRET || 'CHANGE-THIS-SECRET-BEFORE-PUBLISHING-USE-A-LONG-RANDOM-VALUE',
  resave: false,
  saveUninitialized: false,
  cookie: { httpOnly:true, sameSite:'lax', secure: process.env.NODE_ENV === 'production', maxAge: 30*24*60*60*1000 }
}));
const authLimiter = rateLimit({windowMs:15*60*1000,limit:10,standardHeaders:true,legacyHeaders:false});
const validNick = nick => typeof nick === 'string' && /^[A-Za-z0-9_]{3,24}$/.test(nick);
const validPassword = password => typeof password === 'string' && password.length >= 8 && password.length <= 72;

app.post('/api/register', authLimiter, async (req,res) => {
  const {nick,password} = req.body || {};
  if (!validNick(nick) || !validPassword(password)) return res.status(400).json({error:'Nick inválido ou senha fora do tamanho permitido.'});
  try {
    const hash = await bcrypt.hash(password, 12);
    const result = db.prepare('INSERT INTO players (nick,password_hash) VALUES (?,?)').run(nick,hash);
    req.session.user = {id:Number(result.lastInsertRowid),nick};
    res.status(201).json({user:req.session.user});
  } catch (e) {
    if (String(e.code).includes('SQLITE_CONSTRAINT')) return res.status(409).json({error:'Este nick já está cadastrado.'});
    res.status(500).json({error:'Erro ao criar conta.'});
  }
});
app.post('/api/login', authLimiter, async (req,res) => {
  const {nick,password} = req.body || {};
  if (!validNick(nick) || !validPassword(password)) return res.status(400).json({error:'Nick ou senha inválidos.'});
  const player = db.prepare('SELECT id,nick,password_hash FROM players WHERE nick = ? COLLATE NOCASE').get(nick);
  if (!player || !(await bcrypt.compare(password,player.password_hash))) return res.status(401).json({error:'Nick ou senha incorretos.'});
  req.session.regenerate(err => {
    if (err) return res.status(500).json({error:'Não foi possível iniciar a sessão.'});
    req.session.user = {id:player.id,nick:player.nick};
    req.session.save(() => res.json({user:req.session.user}));
  });
});
app.get('/api/me', (req,res) => res.json({user:req.session.user || null}));
app.post('/api/logout', (req,res) => req.session.destroy(() => {
  res.clearCookie('intency.sid');
  res.json({ok:true});
}));

app.use(express.static(__dirname));
app.get('*', (req,res) => res.sendFile(path.join(__dirname,'index.html')));
const port = process.env.PORT || 3000;
app.listen(port, () => console.log(`INTENCY ROLEPLAY online na porta ${port}`));
