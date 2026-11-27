const express = require('express');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');

const router = express.Router();

const JWT_SECRET = process.env.JWT_SECRET || 'desk_portal_secret_2026';
const ROLES = ['member', 'manager'];

const accounts = [];
const requests = [
  {
    id: 1,
    title: 'Request staging environment credentials',
    status: 'approved',
    ownerEmail: 'demo.member@example.com',
    createdAt: new Date().toISOString()
  }
];

function signAuthToken(account) {
  return jwt.sign(
    {
      id: account.id,
      fullName: account.fullName,
      email: account.email,
      role: account.role
    },
    JWT_SECRET,
    { expiresIn: '2h' }
  );
}

function authenticate(req, res, next) {
  const header = req.headers.authorization;
  const token =
    header && header.startsWith('Bearer ') ? header.split(' ')[1] : null;

  if (!token) {
    return res.status(401).json({
      ok: false,
      message: 'Missing bearer token. Please sign in first.'
    });
  }

  try {
    req.auth = jwt.verify(token, JWT_SECRET);
    return next();
  } catch {
    return res.status(403).json({
      ok: false,
      message: 'Token is invalid or has expired.'
    });
  }
}

function requireRole(...allowedRoles) {
  return (req, res, next) => {
    if (!req.auth || !allowedRoles.includes(req.auth.role)) {
      return res.status(403).json({
        ok: false,
        message: 'Forbidden: your role cannot perform this action.'
      });
    }
    return next();
  };
}

function cleanAccount(account) {
  const { passwordHash, ...safe } = account;
  return safe;
}

// POST /api/v1/register
router.post('/register', async (req, res) => {
  try {
    const { fullName, email, password, role } = req.body;
    const chosenRole = (role || 'member').toLowerCase().trim();

    if (!fullName || !email || !password) {
      return res.status(400).json({
        ok: false,
        message: 'Full name, email, and password are required.'
      });
    }

    if (password.length < 6) {
      return res.status(400).json({
        ok: false,
        message: 'Password must be at least 6 characters.'
      });
    }

    if (!ROLES.includes(chosenRole)) {
      return res.status(400).json({
        ok: false,
        message: 'Role must be either "member" or "manager".'
      });
    }

    const normalizedEmail = email.trim().toLowerCase();
    if (accounts.some((a) => a.email === normalizedEmail)) {
      return res.status(409).json({
        ok: false,
        message: 'That email address is already registered.'
      });
    }

    const passwordHash = await bcrypt.hash(password, 10);
    const account = {
      id: accounts.length + 1,
      fullName: fullName.trim(),
      email: normalizedEmail,
      passwordHash,
      role: chosenRole,
      joinedAt: new Date().toISOString()
    };

    accounts.push(account);
    const token = signAuthToken(account);

    return res.status(201).json({
      ok: true,
      message: 'Registration completed successfully.',
      token,
      account: cleanAccount(account)
    });
  } catch {
    return res.status(500).json({
      ok: false,
      message: 'Server error during registration.'
    });
  }
});

// POST /api/v1/signin
router.post('/signin', async (req, res) => {
  try {
    const { email, password } = req.body;

    if (!email || !password) {
      return res.status(400).json({
        ok: false,
        message: 'Email and password are required.'
      });
    }

    const normalizedEmail = email.trim().toLowerCase();
    const account = accounts.find((a) => a.email === normalizedEmail);

    if (!account || !(await bcrypt.compare(password, account.passwordHash))) {
      return res.status(401).json({
        ok: false,
        message: 'Invalid credentials.'
      });
    }

    const token = signAuthToken(account);

    return res.status(200).json({
      ok: true,
      message: 'Welcome back! Signed in.',
      token,
      account: cleanAccount(account)
    });
  } catch {
    return res.status(500).json({
      ok: false,
      message: 'Server error during sign in.'
    });
  }
});

// GET /api/v1/me & PATCH /api/v1/me
router.get('/me', authenticate, (req, res) => {
  const account = accounts.find((a) => a.id === req.auth.id);
  if (!account) {
    return res.status(404).json({ ok: false, message: 'Account not found.' });
  }
  return res.json({ ok: true, account: cleanAccount(account) });
});

router.patch('/me', authenticate, (req, res) => {
  const account = accounts.find((a) => a.id === req.auth.id);
  if (!account) {
    return res.status(404).json({ ok: false, message: 'Account not found.' });
  }

  if (req.body.fullName !== undefined) {
    const val = String(req.body.fullName).trim();
    if (!val) {
      return res.status(400).json({ ok: false, message: 'Full name cannot be empty.' });
    }
    account.fullName = val;
  }

  if (req.body.email !== undefined) {
    const val = String(req.body.email).trim().toLowerCase();
    if (!val) {
      return res.status(400).json({ ok: false, message: 'Email cannot be empty.' });
    }
    const taken = accounts.some((a) => a.email === val && a.id !== account.id);
    if (taken) {
      return res.status(409).json({ ok: false, message: 'Email already in use.' });
    }
    account.email = val;
  }

  const token = signAuthToken(account);
  return res.json({
    ok: true,
    message: 'Profile details updated.',
    token,
    account: cleanAccount(account)
  });
});

// GET & POST /api/v1/requests
router.get('/requests', authenticate, (req, res) => {
  const account = accounts.find((a) => a.id === req.auth.id);
  if (!account) {
    return res.status(404).json({ ok: false, message: 'Account not found.' });
  }

  const visibleRequests =
    account.role === 'manager'
      ? requests
      : requests.filter((r) => r.ownerEmail === account.email);

  return res.json({
    ok: true,
    account: cleanAccount(account),
    requests: visibleRequests
  });
});

router.post('/requests', authenticate, (req, res) => {
  const account = accounts.find((a) => a.id === req.auth.id);
  if (!account) {
    return res.status(404).json({ ok: false, message: 'Account not found.' });
  }

  const title = String(req.body.title || '').trim();
  if (!title) {
    return res.status(400).json({ ok: false, message: 'Request title is required.' });
  }

  const newReq = {
    id: requests.length + 1,
    title,
    status: 'pending',
    ownerEmail: account.email,
    createdAt: new Date().toISOString()
  };

  requests.push(newReq);
  return res.status(201).json({
    ok: true,
    message: 'New request submitted.',
    request: newReq
  });
});

// PATCH /api/v1/requests/:id (Manager approves/rejects)
router.patch('/requests/:id', authenticate, requireRole('manager'), (req, res) => {
  const reqId = Number(req.params.id);
  const status = String(req.body.status || '').toLowerCase().trim();
  const allowedStatus = ['pending', 'approved', 'rejected'];

  if (!allowedStatus.includes(status)) {
    return res.status(400).json({ ok: false, message: 'Invalid status value.' });
  }

  const item = requests.find((r) => r.id === reqId);
  if (!item) {
    return res.status(404).json({ ok: false, message: 'Request not found.' });
  }

  item.status = status;
  return res.json({ ok: true, message: `Request marked as ${status}.`, request: item });
});

// GET / PATCH / DELETE /api/v1/accounts (Manager only)
router.get('/accounts', authenticate, requireRole('manager'), (req, res) => {
  return res.json({
    ok: true,
    accounts: accounts.map(cleanAccount)
  });
});

router.patch('/accounts/:id', authenticate, requireRole('manager'), (req, res) => {
  const id = Number(req.params.id);
  const nextRole = String(req.body.role || '').toLowerCase().trim();

  if (!ROLES.includes(nextRole)) {
    return res.status(400).json({ ok: false, message: 'Role must be member or manager.' });
  }

  const target = accounts.find((a) => a.id === id);
  if (!target) {
    return res.status(404).json({ ok: false, message: 'Account not found.' });
  }

  target.role = nextRole;
  return res.json({
    ok: true,
    message: `${target.fullName} is now ${nextRole}.`,
    account: cleanAccount(target)
  });
});

router.delete('/accounts/:id', authenticate, requireRole('manager'), (req, res) => {
  const id = Number(req.params.id);
  const idx = accounts.findIndex((a) => a.id === id);

  if (idx === -1) {
    return res.status(404).json({ ok: false, message: 'Account not found.' });
  }

  if (accounts[idx].id === req.auth.id) {
    return res.status(400).json({
      ok: false,
      message: 'You cannot delete your own active manager account.'
    });
  }

  const [deleted] = accounts.splice(idx, 1);
  return res.json({
    ok: true,
    message: `Removed account for ${deleted.fullName}.`
  });
});

module.exports = router;
