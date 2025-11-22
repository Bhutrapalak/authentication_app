const express = require('express');
const http = require('http');
const { Server } = require('socket.io');
const path = require('path');
const session = require('express-session');
const crypto = require('crypto');

const app = express();
const server = http.createServer(app);
const io = new Server(server, { cors: { origin: false } });

// Body parser
app.use(express.json());

// Session middleware (in-memory store for simplicity)
const sessionMiddleware = session({
  secret: process.env.SESSION_SECRET || crypto.randomBytes(32).toString('hex'),
  resave: false,
  saveUninitialized: false,
  cookie: {
    httpOnly: true,
    sameSite: 'lax',
    maxAge: 24 * 60 * 60 * 1000 // 24 hours
  },
});

app.use(sessionMiddleware);

// Share session with Socket.IO engine
io.engine.use(sessionMiddleware);

app.use(express.static(path.join(__dirname, 'public')));

// Connected users map: username -> socketId
const users = {};

// Very simple in-memory user store: username -> { passwordHash }
// NOTE: For demo only. Replace with a real DB in production.
const registeredUsers = new Map();

const hashPassword = (password) =>
  crypto.createHash('sha256').update(password).digest('hex');

const sanitizeInput = (input) => typeof input === 'string' ? input.trim().substring(0, 100) : '';
const isValidUsername = (username) => username && username.length >= 2 && username.length <= 20 && /^[a-zA-Z0-9_-]+$/.test(username);
const getCurrentTime = () => new Date().toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', hour12: true });

// Authenticate Socket.IO connections using the session
io.use((socket, next) => {
  const req = socket.request;
  const sess = req.session;
  
  // Check if session exists and has valid user
  if (sess && sess.user && sess.user.username) {
    // Attach username to socket for easy access
    socket.username = sess.user.username;
    return next();
  }
  
  // Reject unauthorized connections
  next(new Error('Unauthorized - Please log in first'));
});

io.on('connection', (socket) => {
  const username = socket.username;
  
  if (!username) {
    socket.disconnect(true);
    return;
  }

  console.log(`✅ User connected: ${socket.id} as ${username}`);

  // Check if user is already connected from another session
  if (users[username]) {
    console.log(`⚠️  User '${username}' already connected, disconnecting old session`);
    const oldSocketId = users[username];
    const oldSocket = io.sockets.sockets.get(oldSocketId);
    if (oldSocket) {
      oldSocket.emit('error', 'You have been logged in from another location');
      oldSocket.disconnect(true);
    }
  }

  // Register presence
  users[username] = socket.id;
  io.emit('update users', Object.keys(users));
  socket.emit('login success', username);

  socket.on('private message', ({ recipient, message }) => {
    const sanitizedMessage = sanitizeInput(message);
    const sender = socket.username;

    if (!sender) return socket.emit('error', 'You must be logged in to send messages.');
    if (!sanitizedMessage) return socket.emit('error', 'Message cannot be empty.');
    if (!users[recipient]) return socket.emit('error', `User '${recipient}' not found.`);
    if (sender === recipient) return socket.emit('error', 'You cannot message yourself.');

    const messageData = { sender, message: sanitizedMessage, time: getCurrentTime() };

    console.log(`Message: ${sender} → ${recipient}`);
    
    io.to(users[recipient]).emit('private message', messageData);
    socket.emit('private message', messageData);
  });

  socket.on('typing', ({ recipient, isTyping }) => {
    if (socket.username && users[recipient]) {
      io.to(users[recipient]).emit('typing', { sender: socket.username, isTyping });
    }
  });

  socket.on('disconnect', () => {
    if (socket.username) {
      delete users[socket.username];
      io.emit('update users', Object.keys(users));
      console.log(`❌ User '${socket.username}' disconnected`);
    }
  });
});

app.use((err, req, res, next) => {
  console.error('Server error:', err);
  res.status(500).json({ error: 'Internal server error' });
});

const PORT = process.env.PORT || 3000;
server.listen(PORT, () => {
  console.log(`🚀 Server running on http://localhost:${PORT}`);
});

// ---------- HTTP Auth Endpoints ----------

// POST /api/login { username, password }
app.post('/api/login', (req, res) => {
  const { username, password } = req.body || {};
  const sanitizedUsername = sanitizeInput(username);
  const sanitizedPassword = typeof password === 'string' ? password : '';

  if (!isValidUsername(sanitizedUsername)) {
    return res.status(400).json({ error: 'Invalid username format. Use 2-20 alphanumeric characters.' });
  }
  if (sanitizedPassword.length < 4) {
    return res.status(400).json({ error: 'Password must be at least 4 characters.' });
  }

  const existing = registeredUsers.get(sanitizedUsername);
  const hashed = hashPassword(sanitizedPassword);

  if (!existing) {
    // Auto-register for simplicity
    registeredUsers.set(sanitizedUsername, { passwordHash: hashed });
    console.log(`📝 New user registered: ${sanitizedUsername}`);
  } else if (existing.passwordHash !== hashed) {
    return res.status(401).json({ error: 'Invalid credentials.' });
  }

  // Set session data
  req.session.user = { username: sanitizedUsername };
  
  // Save session before responding
  req.session.save((err) => {
    if (err) {
      console.error('Session save error:', err);
      return res.status(500).json({ error: 'Failed to save session' });
    }
    console.log(`✅ User logged in: ${sanitizedUsername}`);
    return res.json({ ok: true, username: sanitizedUsername });
  });
});

// POST /api/logout
app.post('/api/logout', (req, res) => {
  const username = req.session?.user?.username;
  
  req.session.destroy((err) => {
    if (err) {
      console.error('Session destroy error:', err);
      return res.status(500).json({ error: 'Failed to logout' });
    }
    
    if (username) {
      console.log(`👋 User logged out: ${username}`);
    }
    
    res.json({ ok: true });
  });
});

// GET /api/auth/check - Check if user is authenticated
app.get('/api/auth/check', (req, res) => {
  if (req.session && req.session.user && req.session.user.username) {
    return res.json({ authenticated: true, username: req.session.user.username });
  }
  return res.json({ authenticated: false });
});
