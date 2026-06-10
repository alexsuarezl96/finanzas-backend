/**
 * Mis Finanzas · Alexander Suárez
 * Backend — Google OAuth + sesión
 * Deploy: Render.com (free tier)
 */

const express        = require('express');
const session        = require('express-session');
const { OAuth2Client } = require('google-auth-library');
const cors           = require('cors');
const path           = require('path');

const app    = express();
const client = new OAuth2Client(process.env.GOOGLE_CLIENT_ID);

// ── ALLOWED EMAIL ──────────────────────────────────────────
// Solo tu cuenta Google puede entrar
const ALLOWED_EMAIL = process.env.ALLOWED_EMAIL || 'tu-correo@gmail.com';

// ── MIDDLEWARE ─────────────────────────────────────────────
app.use(express.json());
app.use(express.urlencoded({ extended: true }));

app.use(cors({
  origin: process.env.FRONTEND_URL || 'http://localhost:3000',
  credentials: true,
}));

app.use(session({
  secret: process.env.SESSION_SECRET || 'cambia-esto-en-produccion',
  resave: false,
  saveUninitialized: false,
  cookie: {
    secure: process.env.NODE_ENV === 'production',
    httpOnly: true,
    maxAge: 7 * 24 * 60 * 60 * 1000, // 7 días
    sameSite: process.env.NODE_ENV === 'production' ? 'none' : 'lax',
  },
}));

// ── HEALTH CHECK ───────────────────────────────────────────
app.get('/api/health', (req, res) => {
  res.json({ ok: true, ts: Date.now() });
});

// ── AUTH: verificar sesión activa ──────────────────────────
app.get('/api/auth/me', (req, res) => {
  if (req.session && req.session.user) {
    res.json({ loggedIn: true, user: req.session.user });
  } else {
    res.json({ loggedIn: false });
  }
});

// ── AUTH: login con Google ID Token ───────────────────────
// El frontend usa Google Identity Services (botón "Sign in with Google")
// que nos da un credential (JWT). Lo verificamos aquí.
app.post('/api/auth/google', async (req, res) => {
  const { credential } = req.body;

  if (!credential) {
    return res.status(400).json({ error: 'Token requerido' });
  }

  try {
    const ticket = await client.verifyIdToken({
      idToken: credential,
      audience: process.env.GOOGLE_CLIENT_ID,
    });

    const payload = ticket.getPayload();
    const email   = payload.email;
    const name    = payload.name;
    const picture = payload.picture;

    // Verificar que sea tu correo
    if (email !== ALLOWED_EMAIL) {
      return res.status(403).json({
        error: 'Acceso denegado',
        message: 'Este correo no tiene permiso para acceder.',
      });
    }

    // Guardar sesión
    req.session.user = { email, name, picture };
    req.session.save();

    res.json({ ok: true, user: { email, name, picture } });

  } catch (err) {
    console.error('Google auth error:', err.message);
    res.status(401).json({ error: 'Token inválido o expirado' });
  }
});

// ── AUTH: logout ───────────────────────────────────────────
app.post('/api/auth/logout', (req, res) => {
  req.session.destroy(() => {
    res.clearCookie('connect.sid');
    res.json({ ok: true });
  });
});

// ── MIDDLEWARE: proteger rutas de datos ────────────────────
function requireAuth(req, res, next) {
  if (req.session && req.session.user) return next();
  res.status(401).json({ error: 'No autenticado' });
}

// ── DATA: ping (para verificar que el auth funciona) ───────
app.get('/api/data/ping', requireAuth, (req, res) => {
  res.json({ ok: true, user: req.session.user });
});

// ── START ──────────────────────────────────────────────────
const PORT = process.env.PORT || 4000;
app.listen(PORT, () => {
  console.log(`✅ Servidor corriendo en puerto ${PORT}`);
  console.log(`   Email permitido: ${ALLOWED_EMAIL}`);
  console.log(`   Frontend URL:    ${process.env.FRONTEND_URL || 'http://localhost:3000'}`);
});
