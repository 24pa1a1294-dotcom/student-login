const express = require('express');
const bodyParser = require('body-parser');
const bcrypt = require('bcrypt');
const sqlite3 = require('sqlite3').verbose();
const path = require('path');
const cookieSession = require('cookie-session');

const app = express();
const dbFile = path.join(__dirname, 'data', 'users.db');
const db = new sqlite3.Database(dbFile);

app.set('view engine', 'ejs');
app.set('views', path.join(__dirname, 'views'));
app.use(express.static(path.join(__dirname, 'public')));
app.use(bodyParser.urlencoded({ extended: false }));
app.use(cookieSession({
  name: 'session',
  keys: ['secretKey1', 'secretKey2'],
  maxAge: 24 * 60 * 60 * 1000
}));

const createTableSQL = `
CREATE TABLE IF NOT EXISTS users (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  name TEXT NOT NULL,
  email TEXT NOT NULL UNIQUE,
  password TEXT NOT NULL,
  created_at DATETIME DEFAULT CURRENT_TIMESTAMP
);`;

 db.run(createTableSQL, (err) => {
  if (err) {
    console.error('Database table creation failed:', err);
  } else {
    console.log('Database initialized.');
  }
});

function requireAuth(req, res, next) {
  if (req.session && req.session.userId) {
    next();
  } else {
    res.redirect('/login');
  }
}

app.get('/', (req, res) => {
  if (req.session && req.session.userId) {
    return res.redirect('/dashboard');
  }
  res.redirect('/login');
});

app.get('/signup', (req, res) => {
  res.render('signup', { error: null, formData: {} });
});

app.post('/signup', async (req, res) => {
  const { name, email, password, confirmPassword } = req.body;

  if (!name || !email || !password || !confirmPassword) {
    return res.render('signup', { error: 'All fields are required.', formData: req.body });
  }

  if (password !== confirmPassword) {
    return res.render('signup', { error: 'Passwords do not match.', formData: req.body });
  }

  const hashedPassword = await bcrypt.hash(password, 10);

  const insertSQL = `INSERT INTO users (name, email, password) VALUES (?, ?, ?)`;
  db.run(insertSQL, [name.trim(), email.trim().toLowerCase(), hashedPassword], function (err) {
    if (err) {
      if (err.message.includes('UNIQUE constraint failed')) {
        return res.render('signup', { error: 'Email is already registered.', formData: req.body });
      }
      console.error(err);
      return res.render('signup', { error: 'Server error. Please try again later.', formData: req.body });
    }

    req.session.userId = this.lastID;
    req.session.userName = name.trim();
    res.redirect('/dashboard');
  });
});

app.get('/login', (req, res) => {
  res.render('login', { error: null, formData: {} });
});

app.post('/login', (req, res) => {
  const { email, password } = req.body;
  if (!email || !password) {
    return res.render('login', { error: 'Email and password are required.', formData: req.body });
  }

  const query = `SELECT * FROM users WHERE email = ?`;
  db.get(query, [email.trim().toLowerCase()], async (err, user) => {
    if (err) {
      console.error(err);
      return res.render('login', { error: 'Server error. Please try again later.', formData: req.body });
    }

    if (!user) {
      return res.render('login', { error: 'Invalid email or password.', formData: req.body });
    }

    const passwordMatches = await bcrypt.compare(password, user.password);
    if (!passwordMatches) {
      return res.render('login', { error: 'Invalid email or password.', formData: req.body });
    }

    req.session.userId = user.id;
    req.session.userName = user.name;
    res.redirect('/dashboard');
  });
});

app.get('/dashboard', requireAuth, (req, res) => {
  res.render('dashboard', { name: req.session.userName });
});

app.post('/logout', (req, res) => {
  req.session = null;
  res.redirect('/login');
});

const PORT = process.env.PORT || 3000;
app.listen(PORT, () => {
  console.log(`Server running on http://localhost:${PORT}`);
});
