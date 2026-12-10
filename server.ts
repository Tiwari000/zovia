import 'dotenv/config';
import express, { Request, Response, NextFunction } from 'express';
import fs from 'fs';
import path from 'path';
import { pathToFileURL } from 'url';
import {
  MOBILE_ERROR_MSG,
  validateEmailAddress,
  validateIndianMobile,
} from './src/utils/validation.js';
import {
  checkRateLimit,
  clearRateLimit,
  consumeVerifiedOtpToken,
  createSession,
  issueOtp,
  recordFailedAttempt,
  revokeAllUserSessions,
  revokeSessionToken,
  ServerPrincipal,
  verifyOtpCode,
  verifyPassword,
  verifySessionToken,
} from './server/crypto.js';
import { HttpError, ZoviaVaultStore } from './server/db.js';
import type { AppUser } from './src/types/index.js';

interface AuthenticatedRequest extends Request {
  principal?: ServerPrincipal;
  sessionToken?: string;
}

const COOKIE_NAME = 'zovia_session';

function parseCookies(cookieHeader: string | undefined): Record<string, string> {
  const out: Record<string, string> = {};
  if (!cookieHeader) return out;
  for (const part of cookieHeader.split(';')) {
    const idx = part.indexOf('=');
    if (idx <= 0) continue;
    const k = part.slice(0, idx).trim();
    const v = part.slice(idx + 1).trim();
    try {
      out[k] = decodeURIComponent(v);
    } catch {
      out[k] = v;
    }
  }
  return out;
}

function extractSessionToken(req: Request): string | null {
  const authHeader = req.headers.authorization;
  if (typeof authHeader === 'string' && authHeader.startsWith('Bearer ')) {
    return authHeader.slice(7).trim();
  }
  const cookies = parseCookies(req.headers.cookie);
  return cookies[COOKIE_NAME] || null;
}

function setSessionCookie(res: Response, token: string, rememberMe: boolean): void {
  const maxAgeSec = rememberMe ? 7 * 24 * 60 * 60 : 12 * 60 * 60;
  res.cookie(COOKIE_NAME, token, {
    httpOnly: true,
    sameSite: 'lax',
    path: '/',
    maxAge: maxAgeSec * 1000,
  });
}

function clearSessionCookie(res: Response): void {
  res.clearCookie(COOKIE_NAME, {
    httpOnly: true,
    sameSite: 'lax',
    path: '/',
  });
}

export function createApiApp(vault = new ZoviaVaultStore()) {
  const app = express();
  app.use(express.json({ limit: '1mb' }));

  // Privacy & Security headers (keeps iframe compatibility for preview while disabling MIME sniffing & API caching)
  app.use((req: Request, res: Response, next: NextFunction) => {
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
    if (req.path.startsWith('/api')) {
      res.setHeader('Cache-Control', 'no-store, no-cache, must-revalidate, private');
    }
    next();
  });

  // Strict server-side session extractor — ignores any spoofed identity headers or body IDs
  const requireAuth = (req: AuthenticatedRequest, res: Response, next: NextFunction) => {
    const token = extractSessionToken(req);
    const session = verifySessionToken(token);
    if (!session) {
      clearSessionCookie(res);
      res.status(401).json({ error: 'Authentication required. Please log in to your ZOVIA account.' });
      return;
    }
    req.principal = session.principal;
    req.sessionToken = token || undefined;
    next();
  };

  const requireRole = (...allowed: ServerPrincipal['role'][]) => {
    return (req: AuthenticatedRequest, res: Response, next: NextFunction) => {
      if (!req.principal || !allowed.includes(req.principal.role)) {
        res.status(403).json({
          error: 'Privacy Shield Access Denied: You do not have permission for this resource.',
        });
        return;
      }
      next();
    };
  };

  // Per-salon real-time SSE subscriber rooms (strict salon isolation, anonymous counts only)
  const telemetrySubscribers = new Map<string, Set<Response>>();

  const broadcastSalonTelemetry = (salonId: string) => {
    const clients = telemetrySubscribers.get(salonId);
    if (!clients || clients.size === 0) return;
    try {
      const snapshot = vault.getPublicSalonTelemetry(salonId);
      const frame = `event: telemetry\ndata: ${JSON.stringify(snapshot)}\n\n`;
      for (const clientRes of Array.from(clients)) {
        try {
          clientRes.write(frame);
        } catch {
          clients.delete(clientRes);
        }
      }
    } catch {
      // Ignore broadcast errors for removed salons
    }
  };

  const broadcastSalonBookingUpdate = (salonId: string, tokenId: string) => {
    const clients = telemetrySubscribers.get(salonId);
    if (!clients || clients.size === 0) return;
    const frame = `event: booking_update\ndata: ${JSON.stringify({
      salonId,
      tokenId,
      timestamp: Date.now(),
    })}\n\n`;
    for (const clientRes of Array.from(clients)) {
      try {
        clientRes.write(frame);
      } catch {
        clients.delete(clientRes);
      }
    }
  };

  // Authenticated user-scoped SSE stream so Customer My Bookings and Salon Owner Booking Requests sync automatically across tabs/browsers without reload
  const userEventSubscribers = new Map<
    string,
    Set<{ res: Response; role: ServerPrincipal['role']; salonId?: string }>
  >();

  const broadcastUserBookingEvent = (params: {
    salonId: string;
    customerId?: string;
    tokenId: string;
    action: string;
  }) => {
    const frame = `event: booking_update\ndata: ${JSON.stringify({
      salonId: params.salonId,
      tokenId: params.tokenId,
      action: params.action,
      timestamp: Date.now(),
    })}\n\n`;

    for (const [subKey, listeners] of userEventSubscribers.entries()) {
      for (const listener of Array.from(listeners)) {
        const matchesCustomer =
          listener.role === 'customer' && params.customerId && subKey === `customer:${params.customerId}`;
        const matchesOwner =
          listener.role === 'owner' && listener.salonId === params.salonId;
        if (!matchesCustomer && !matchesOwner) continue;
        try {
          listener.res.write(frame);
        } catch {
          listeners.delete(listener);
        }
      }
    }
  };

  // ==================== HEALTH & PUBLIC DISCOVERY ====================
  app.get('/api/health', (_req, res) => {
    res.json({ ok: true, brand: 'ZOVIA', privacyShield: 'active' });
  });

  app.get('/api/public/discovery', (_req, res) => {
    res.json(vault.getPublicDiscoveryData());
  });

  app.get('/api/public/salons/:salonId/booked-slots', (req, res) => {
    try {
      const dateQuery = typeof req.query.date === 'string' ? req.query.date : undefined;
      const payload = vault.getPublicBookedSlots(String(req.params.salonId), dateQuery);
      res.json({ ok: true, ...payload });
    } catch (err) {
      if (err instanceof HttpError) {
        res.status(err.status).json({ error: err.message });
        return;
      }
      res.status(500).json({ error: 'Failed to load salon slot availability.' });
    }
  });

  app.get('/api/public/salons/:salonId/telemetry', (req, res) => {
    try {
      const telemetry = vault.getPublicSalonTelemetry(String(req.params.salonId));
      res.json({ ok: true, telemetry });
    } catch (err) {
      if (err instanceof HttpError) {
        res.status(err.status).json({ error: err.message });
        return;
      }
      res.status(500).json({ error: 'Failed to load salon live telemetry.' });
    }
  });

  app.get('/api/salons/:salonId/telemetry/stream', (req, res) => {
    const salonId = String(req.params.salonId);
    let initialTelemetry;
    try {
      initialTelemetry = vault.getPublicSalonTelemetry(salonId);
    } catch (err) {
      if (err instanceof HttpError) {
        res.status(err.status).json({ error: err.message });
        return;
      }
      res.status(404).json({ error: 'Salon not found.' });
      return;
    }

    res.setHeader('Content-Type', 'text/event-stream');
    res.setHeader('Cache-Control', 'no-cache, no-transform');
    res.setHeader('Connection', 'keep-alive');
    res.setHeader('X-Accel-Buffering', 'no');
    res.flushHeaders?.();

    let room = telemetrySubscribers.get(salonId);
    if (!room) {
      room = new Set<Response>();
      telemetrySubscribers.set(salonId, room);
    }
    room.add(res);

    res.write(`event: telemetry\ndata: ${JSON.stringify(initialTelemetry)}\n\n`);

    const keepaliveTimer = setInterval(() => {
      try {
        const latest = vault.getPublicSalonTelemetry(salonId);
        res.write(`event: telemetry\ndata: ${JSON.stringify(latest)}\n\n`);
      } catch {
        // Ignore stream cleanup race
      }
    }, 10_000);

    req.on('close', () => {
      clearInterval(keepaliveTimer);
      room?.delete(res);
      if (room && room.size === 0) {
        telemetrySubscribers.delete(salonId);
      }
    });
  });

  app.get('/api/user/events/stream', requireAuth, (req: AuthenticatedRequest, res) => {
    const principal = req.principal!;
    const subKey =
      principal.role === 'owner' && principal.salonId
        ? `owner:${principal.salonId}:${principal.userId}`
        : `${principal.role}:${principal.userId}`;

    res.setHeader('Content-Type', 'text/event-stream');
    res.setHeader('Cache-Control', 'no-cache, no-transform');
    res.setHeader('Connection', 'keep-alive');
    res.setHeader('X-Accel-Buffering', 'no');
    res.flushHeaders?.();

    let listeners = userEventSubscribers.get(subKey);
    if (!listeners) {
      listeners = new Set();
      userEventSubscribers.set(subKey, listeners);
    }
    const entry = { res, role: principal.role, salonId: principal.salonId };
    listeners.add(entry);

    res.write(`event: ready\ndata: ${JSON.stringify({ ok: true, role: principal.role, timestamp: Date.now() })}\n\n`);

    const pingTimer = setInterval(() => {
      try {
        res.write(`: keepalive ${Date.now()}\n\n`);
      } catch {
        // ignore cleanup race
      }
    }, 15_000);

    req.on('close', () => {
      clearInterval(pingTimer);
      listeners?.delete(entry);
      if (listeners && listeners.size === 0) {
        userEventSubscribers.delete(subKey);
      }
    });
  });

  // ==================== OTP VERIFICATION ====================
  app.post('/api/auth/otp/send', (req, res) => {
    const mobile = typeof req.body?.mobile === 'string' ? req.body.mobile : '';
    const purpose = req.body?.purpose as 'customer_signup' | 'owner_signup' | 'password_reset' | 'login' | undefined;
    const validPurposes = ['customer_signup', 'owner_signup', 'password_reset', 'login'];
    if (!purpose || !validPurposes.includes(purpose)) {
      res.status(400).json({ error: 'Invalid OTP purpose.' });
      return;
    }

    const mobileCheck = validateIndianMobile(mobile);
    if (!mobileCheck.ok || !mobileCheck.normalized) {
      res.status(400).json({ error: MOBILE_ERROR_MSG });
      return;
    }

    if (purpose === 'password_reset') {
      const hasAccount =
        Boolean(vault.findCustomerByMobile(mobileCheck.normalized)) ||
        Boolean(vault.findOwnerByIdentifier(mobileCheck.normalized));
      if (!hasAccount) {
        res.status(404).json({ error: 'No registered ZOVIA account found for this 10-digit mobile number.' });
        return;
      }
    }

    const clientIp = req.ip || 'local';
    const rlKey = `otp:${clientIp}:${mobileCheck.normalized}`;
    const rl = checkRateLimit(rlKey, 6, 5 * 60 * 1000, 5 * 60 * 1000);
    if (!rl.allowed) {
      res.status(429).json({
        error: `Too many OTP requests. Please wait ${rl.retryAfterSeconds}s before trying again.`,
      });
      return;
    }

    const issued = issueOtp(mobileCheck.normalized, purpose);
    const otpMode = process.env.ZOVIA_OTP_MODE || 'demo';
    res.json({
      ok: true,
      mobile: mobileCheck.normalized,
      expiresInSeconds: issued.expiresInSeconds,
      message: `A 6-digit verification OTP has been sent to +91 ${mobileCheck.normalized}.`,
      ...(otpMode !== 'strict' ? { devOtpPreview: issued.otpCode } : {}),
    });
  });

  app.post('/api/auth/otp/verify', (req, res) => {
    const mobile = typeof req.body?.mobile === 'string' ? req.body.mobile : '';
    const code = typeof req.body?.code === 'string' ? req.body.code : '';
    const purpose = req.body?.purpose as 'customer_signup' | 'owner_signup' | 'password_reset' | 'login' | undefined;

    const mobileCheck = validateIndianMobile(mobile);
    if (!mobileCheck.ok || !mobileCheck.normalized) {
      res.status(400).json({ error: MOBILE_ERROR_MSG });
      return;
    }
    if (!purpose) {
      res.status(400).json({ error: 'Missing verification purpose.' });
      return;
    }

    const result = verifyOtpCode(mobileCheck.normalized, purpose, code);
    if (!result.ok) {
      res.status(400).json({ error: result.error });
      return;
    }

    res.json({
      ok: true,
      verified: true,
      verificationToken: result.verificationToken,
    });
  });

  // ==================== CUSTOMER AUTH ====================
  app.post('/api/auth/customer/signup', (req, res) => {
    try {
      const { name, phone, email, password, otpVerificationToken } = req.body || {};
      const mobileCheck = validateIndianMobile(phone);
      if (!mobileCheck.ok || !mobileCheck.normalized) {
        res.status(400).json({ error: MOBILE_ERROR_MSG });
        return;
      }

      const otpOk = consumeVerifiedOtpToken(otpVerificationToken, mobileCheck.normalized, 'customer_signup');
      if (!otpOk) {
        res.status(400).json({ error: 'Please complete OTP verification for your 10-digit mobile number first.' });
        return;
      }

      const created = vault.registerCustomer({
        name: String(name || ''),
        phone: mobileCheck.normalized,
        email: email ? String(email) : undefined,
        password: String(password || ''),
        mobileVerified: true,
      });

      const principal: ServerPrincipal = {
        userId: created.id,
        role: 'customer',
        name: created.name,
        phone: created.phone,
        email: created.email,
      };
      const { token, record } = createSession(principal, false);
      setSessionCookie(res, token, false);

      res.status(201).json({
        ok: true,
        token,
        expiresAt: record.expiresAt,
        user: vault.toPublicCustomerUser(created),
      });
    } catch (err) {
      if (err instanceof HttpError) {
        res.status(err.status).json({ error: err.message });
        return;
      }
      res.status(500).json({ error: 'Unable to create customer account.' });
    }
  });

  app.post('/api/auth/customer/login', (req, res) => {
    const identifier = typeof req.body?.identifier === 'string' ? req.body.identifier.trim() : '';
    const password = typeof req.body?.password === 'string' ? req.body.password : '';
    const rememberMe = Boolean(req.body?.rememberMe);

    if (!identifier) {
      res.status(400).json({ error: MOBILE_ERROR_MSG });
      return;
    }

    // Enforce strict Indian mobile validation whenever identifier is NOT an email
    if (!identifier.includes('@')) {
      const mobileCheck = validateIndianMobile(identifier);
      if (!mobileCheck.ok) {
        res.status(400).json({ error: MOBILE_ERROR_MSG });
        return;
      }
    } else if (!validateEmailAddress(identifier)) {
      res.status(400).json({ error: 'Please enter a valid email address or 10-digit mobile number.' });
      return;
    }

    const clientIp = req.ip || 'local';
    const rlKey = `cust-login:${clientIp}:${identifier.toLowerCase()}`;
    const rl = checkRateLimit(rlKey);
    if (!rl.allowed) {
      res.status(429).json({
        error: `Too many failed login attempts. Account temporarily locked for ${rl.retryAfterSeconds}s.`,
      });
      return;
    }

    const customer = vault.findCustomerByIdentifier(identifier);
    if (!customer || !password || !verifyPassword(password, customer.passwordHash)) {
      recordFailedAttempt(rlKey);
      res.status(401).json({ error: 'Invalid mobile/email or password. Please check your credentials.' });
      return;
    }

    clearRateLimit(rlKey);
    const principal: ServerPrincipal = {
      userId: customer.id,
      role: 'customer',
      name: customer.name,
      phone: customer.phone,
      email: customer.email,
    };
    const { token, record } = createSession(principal, rememberMe);
    setSessionCookie(res, token, rememberMe);

    res.json({
      ok: true,
      token,
      expiresAt: record.expiresAt,
      user: vault.toPublicCustomerUser(customer),
    });
  });

  // Presentation Demo Account Instant Sign-In (strictly limited to pre-seeded demo emails)
  const DEMO_CUSTOMER_EMAILS = new Set([
    'customer@zovia.in',
    'demo.customer@zovia.in',
    'simran.sandhu@example.com',
    'jasleen@zovia.in',
    'jasleen.kaur@example.com',
    'harpreet@zovia.in',
    'harpreet.s@example.in',
  ]);
  const DEMO_OWNER_EMAILS = new Set([
    'owner@zovia.in',
    'partner@crownblade.in',
    'nova@zovia.in',
    'hello@salonnova.in',
    'aura@zovia.in',
    'care@aurastudio.in',
    'urban@zovia.in',
    'desk@urbanmane.in',
    'luxe@zovia.in',
    'concierge@luxebotanica.in',
  ]);

  app.post('/api/auth/demo-login', (req, res) => {
    const email = typeof req.body?.email === 'string' ? req.body.email.trim().toLowerCase() : '';
    const requestedRole = req.body?.role === 'owner' ? 'owner' : req.body?.role === 'customer' ? 'customer' : undefined;

    if (!email) {
      res.status(400).json({ error: 'Demo email is required.' });
      return;
    }

    if (requestedRole !== 'owner' && DEMO_CUSTOMER_EMAILS.has(email)) {
      const customer = vault.findCustomerByIdentifier(email);
      if (!customer) {
        res.status(404).json({ error: 'Demo customer account not found.' });
        return;
      }
      const principal: ServerPrincipal = {
        userId: customer.id,
        role: 'customer',
        name: customer.name,
        phone: customer.phone,
        email: customer.email,
      };
      const { token, record } = createSession(principal, true);
      setSessionCookie(res, token, true);
      res.json({
        ok: true,
        token,
        expiresAt: record.expiresAt,
        user: vault.toPublicCustomerUser(customer),
      });
      return;
    }

    if (requestedRole !== 'customer' && DEMO_OWNER_EMAILS.has(email)) {
      const owner = vault.findOwnerByIdentifier(email);
      if (!owner) {
        res.status(404).json({ error: 'Demo salon owner account not found.' });
        return;
      }
      const principal: ServerPrincipal = {
        userId: owner.id,
        role: 'owner',
        salonId: owner.salonId,
        name: owner.ownerName,
        phone: owner.phone,
        email: owner.email,
      };
      const { token, record } = createSession(principal, true);
      setSessionCookie(res, token, true);
      res.json({
        ok: true,
        token,
        expiresAt: record.expiresAt,
        user: vault.toPublicOwnerUser(owner),
      });
      return;
    }

    res.status(403).json({
      error: 'Demo instant sign-in is strictly restricted to official ZOVIA presentation demo accounts.',
    });
  });

  // ==================== SALON OWNER & ADMIN AUTH ====================
  app.post('/api/auth/owner/signup', (req, res) => {
    try {
      const {
        ownerName,
        email,
        phone,
        password,
        salonName,
        city,
        address,
        stationsCount,
        openingHours,
        otpVerificationToken,
      } = req.body || {};

      const mobileCheck = validateIndianMobile(phone);
      if (!mobileCheck.ok || !mobileCheck.normalized) {
        res.status(400).json({ error: MOBILE_ERROR_MSG });
        return;
      }

      const otpOk = consumeVerifiedOtpToken(otpVerificationToken, mobileCheck.normalized, 'owner_signup');
      if (!otpOk) {
        res.status(400).json({ error: 'Please complete OTP verification for your 10-digit mobile number first.' });
        return;
      }

      const { owner, salon } = vault.registerOwnerAndSalon({
        ownerName: String(ownerName || ''),
        email: String(email || ''),
        phone: mobileCheck.normalized,
        password: String(password || ''),
        salonName: String(salonName || ''),
        city: String(city || ''),
        address: String(address || ''),
        stationsCount: Number(stationsCount) || 5,
        openingHours: String(openingHours || '09:30 AM – 08:30 PM'),
        mobileVerified: true,
      });

      const principal: ServerPrincipal = {
        userId: owner.id,
        role: 'owner',
        salonId: owner.salonId,
        name: owner.ownerName,
        phone: owner.phone,
        email: owner.email,
      };
      const { token, record } = createSession(principal, true);
      setSessionCookie(res, token, true);

      res.status(201).json({
        ok: true,
        token,
        expiresAt: record.expiresAt,
        user: vault.toPublicOwnerUser(owner),
        salon,
      });
    } catch (err) {
      if (err instanceof HttpError) {
        res.status(err.status).json({ error: err.message });
        return;
      }
      res.status(500).json({ error: 'Unable to register salon owner account.' });
    }
  });

  app.post('/api/auth/owner/login', (req, res) => {
    const identifier = typeof req.body?.identifier === 'string' ? req.body.identifier.trim() : '';
    const password = typeof req.body?.password === 'string' ? req.body.password : '';
    const rememberMe = Boolean(req.body?.rememberMe);

    if (!identifier) {
      res.status(400).json({ error: 'Please enter your registered email address or 10-digit mobile number.' });
      return;
    }

    if (!identifier.includes('@')) {
      const mobileCheck = validateIndianMobile(identifier);
      if (!mobileCheck.ok) {
        res.status(400).json({ error: MOBILE_ERROR_MSG });
        return;
      }
    } else if (!validateEmailAddress(identifier)) {
      res.status(400).json({ error: 'Please enter a valid email address.' });
      return;
    }

    const clientIp = req.ip || 'local';
    const rlKey = `owner-login:${clientIp}:${identifier.toLowerCase()}`;
    const rl = checkRateLimit(rlKey);
    if (!rl.allowed) {
      res.status(429).json({
        error: `Too many failed login attempts. Access temporarily locked for ${rl.retryAfterSeconds}s.`,
      });
      return;
    }

    // Check if Authorized Administrator is signing in via the Partner Portal
    const admin = vault.findAdminByIdentifier(identifier);
    if (admin && verifyPassword(password, admin.passwordHash)) {
      clearRateLimit(rlKey);
      const principal: ServerPrincipal = {
        userId: admin.id,
        role: 'admin',
        name: admin.name,
        phone: admin.phone,
        email: admin.email,
      };
      const { token, record } = createSession(principal, rememberMe);
      setSessionCookie(res, token, rememberMe);
      const user: AppUser = {
        id: admin.id,
        name: admin.name,
        phone: admin.phone,
        email: admin.email,
        role: 'admin',
        mobileVerified: true,
      };
      res.json({ ok: true, token, expiresAt: record.expiresAt, user });
      return;
    }

    const owner = vault.findOwnerByIdentifier(identifier);
    if (!owner || !password || !verifyPassword(password, owner.passwordHash)) {
      recordFailedAttempt(rlKey);
      res.status(401).json({
        error: 'Incorrect email/mobile number or password. Please verify your ZOVIA credentials.',
      });
      return;
    }

    clearRateLimit(rlKey);
    const principal: ServerPrincipal = {
      userId: owner.id,
      role: 'owner',
      salonId: owner.salonId,
      name: owner.ownerName,
      phone: owner.phone,
      email: owner.email,
    };
    const { token, record } = createSession(principal, rememberMe);
    setSessionCookie(res, token, rememberMe);

    res.json({
      ok: true,
      token,
      expiresAt: record.expiresAt,
      user: vault.toPublicOwnerUser(owner),
    });
  });

  app.post('/api/auth/admin/login', (req, res) => {
    const identifier = typeof req.body?.identifier === 'string' ? req.body.identifier.trim() : '';
    const password = typeof req.body?.password === 'string' ? req.body.password : '';
    const clientIp = req.ip || 'local';
    const rlKey = `admin-login:${clientIp}:${identifier.toLowerCase()}`;
    const rl = checkRateLimit(rlKey);
    if (!rl.allowed) {
      res.status(429).json({
        error: `Too many failed login attempts. Try again in ${rl.retryAfterSeconds}s.`,
      });
      return;
    }

    const admin = vault.findAdminByIdentifier(identifier);
    if (!admin || !verifyPassword(password, admin.passwordHash)) {
      recordFailedAttempt(rlKey);
      res.status(401).json({ error: 'Invalid administrator credentials.' });
      return;
    }

    clearRateLimit(rlKey);
    const principal: ServerPrincipal = {
      userId: admin.id,
      role: 'admin',
      name: admin.name,
      phone: admin.phone,
      email: admin.email,
    };
    const { token, record } = createSession(principal, false);
    setSessionCookie(res, token, false);
    res.json({
      ok: true,
      token,
      expiresAt: record.expiresAt,
      user: {
        id: admin.id,
        name: admin.name,
        phone: admin.phone,
        email: admin.email,
        role: 'admin',
        mobileVerified: true,
      },
    });
  });

  // Secure OTP-backed Password Reset
  app.post('/api/auth/password/reset', (req, res) => {
    try {
      const { mobile, newPassword, otpVerificationToken, accountType } = req.body || {};
      const mobileCheck = validateIndianMobile(mobile);
      if (!mobileCheck.ok || !mobileCheck.normalized) {
        res.status(400).json({ error: MOBILE_ERROR_MSG });
        return;
      }
      const otpOk = consumeVerifiedOtpToken(otpVerificationToken, mobileCheck.normalized, 'password_reset');
      if (!otpOk) {
        res.status(400).json({ error: 'Please verify your mobile OTP before resetting your password.' });
        return;
      }

      const { userId } = vault.resetAccountPassword(mobileCheck.normalized, String(newPassword || ''), accountType);
      revokeAllUserSessions(userId);
      res.json({ ok: true, message: 'Password updated securely. Please sign in with your new password.' });
    } catch (err) {
      if (err instanceof HttpError) {
        res.status(err.status).json({ error: err.message });
        return;
      }
      res.status(500).json({ error: 'Unable to reset password.' });
    }
  });

  app.post('/api/auth/password/change', requireAuth, (req: AuthenticatedRequest, res) => {
    try {
      const { currentPassword, newPassword } = req.body || {};
      vault.changeOwnPassword(req.principal!, String(currentPassword || ''), String(newPassword || ''));
      res.json({ ok: true, message: 'Password changed securely.' });
    } catch (err) {
      if (err instanceof HttpError) {
        res.status(err.status).json({ error: err.message });
        return;
      }
      res.status(500).json({ error: 'Unable to change password.' });
    }
  });

  app.get('/api/auth/me', requireAuth, (req: AuthenticatedRequest, res) => {
    const p = req.principal!;
    if (p.role === 'customer') {
      const c = vault.findCustomerByMobile(p.phone);
      if (!c) {
        res.status(401).json({ error: 'Account not found.' });
        return;
      }
      res.json({ ok: true, user: vault.toPublicCustomerUser(c) });
      return;
    }
    if (p.role === 'owner') {
      const o = vault.findOwnerByIdentifier(p.email || p.phone);
      if (!o) {
        res.status(401).json({ error: 'Account not found.' });
        return;
      }
      res.json({ ok: true, user: vault.toPublicOwnerUser(o) });
      return;
    }
    const a = vault.findAdminByIdentifier(p.email || p.phone);
    res.json({
      ok: true,
      user: a
        ? { id: a.id, name: a.name, phone: a.phone, email: a.email, role: 'admin', mobileVerified: true }
        : { id: p.userId, name: p.name, phone: p.phone, email: p.email, role: 'admin', mobileVerified: true },
    });
  });

  app.post('/api/auth/logout', (req, res) => {
    const token = extractSessionToken(req);
    if (token) revokeSessionToken(token);
    clearSessionCookie(res);
    res.json({ ok: true });
  });

  // ==================== CUSTOMER PRIVACY VAULT ROUTES ====================
  app.get('/api/customer/vault', requireAuth, requireRole('customer'), (req: AuthenticatedRequest, res) => {
    try {
      res.json(vault.getCustomerVaultData(req.principal!));
    } catch (err) {
      if (err instanceof HttpError) {
        res.status(err.status).json({ error: err.message });
        return;
      }
      res.status(500).json({ error: 'Failed to load customer vault.' });
    }
  });

  app.get('/api/customer/payments/:bookingId/receipt', requireAuth, requireRole('customer'), (req: AuthenticatedRequest, res) => {
    try {
      const payment = vault.getCustomerReceipt(req.principal!, String(req.params.bookingId));
      res.json({ ok: true, payment });
    } catch (err) {
      if (err instanceof HttpError) {
        res.status(err.status).json({ error: err.message });
        return;
      }
      res.status(500).json({ error: 'Failed to load payment receipt.' });
    }
  });

  app.post('/api/customer/bookings', requireAuth, requireRole('customer'), (req: AuthenticatedRequest, res) => {
    try {
      const result = vault.createCustomerBooking(req.principal!, req.body || {});
      broadcastSalonTelemetry(result.booking.salonId);
      broadcastSalonBookingUpdate(result.booking.salonId, result.booking.id);
      broadcastUserBookingEvent({
        salonId: result.booking.salonId,
        customerId: result.booking.customerId,
        tokenId: result.booking.id,
        action: 'booking_created',
      });
      res.status(201).json({ ok: true, ...result });
    } catch (err) {
      if (err instanceof HttpError) {
        res.status(err.status).json({ error: err.message });
        return;
      }
      res.status(500).json({ error: 'Failed to create appointment request.' });
    }
  });

  app.post('/api/customer/bookings/:tokenId/cancel', requireAuth, requireRole('customer'), (req: AuthenticatedRequest, res) => {
    try {
      const booking = vault.cancelCustomerBooking(req.principal!, String(req.params.tokenId));
      broadcastSalonTelemetry(booking.salonId);
      broadcastSalonBookingUpdate(booking.salonId, booking.id);
      broadcastUserBookingEvent({
        salonId: booking.salonId,
        customerId: booking.customerId,
        tokenId: booking.id,
        action: 'booking_cancelled',
      });
      res.json({ ok: true, booking });
    } catch (err) {
      if (err instanceof HttpError) {
        res.status(err.status).json({ error: err.message });
        return;
      }
      res.status(500).json({ error: 'Failed to cancel booking.' });
    }
  });

  app.delete('/api/customer/bookings/:tokenId/face-data', requireAuth, requireRole('customer'), (req: AuthenticatedRequest, res) => {
    try {
      const booking = vault.deleteCustomerFaceData(req.principal!, String(req.params.tokenId));
      broadcastSalonTelemetry(booking.salonId);
      broadcastSalonBookingUpdate(booking.salonId, booking.id);
      broadcastUserBookingEvent({
        salonId: booking.salonId,
        customerId: booking.customerId,
        tokenId: booking.id,
        action: 'face_data_deleted',
      });
      res.json({ ok: true, booking });
    } catch (err) {
      if (err instanceof HttpError) {
        res.status(err.status).json({ error: err.message });
        return;
      }
      res.status(500).json({ error: 'Failed to delete biometric verification data.' });
    }
  });

  app.post('/api/customer/bookings/:tokenId/reschedule', requireAuth, requireRole('customer'), (req: AuthenticatedRequest, res) => {
    try {
      const booking = vault.rescheduleCustomerBooking(
        req.principal!,
        String(req.params.tokenId),
        String(req.body?.newTime || ''),
        req.body?.newDate ? String(req.body.newDate) : undefined
      );
      broadcastSalonBookingUpdate(booking.salonId, booking.id);
      broadcastUserBookingEvent({
        salonId: booking.salonId,
        customerId: booking.customerId,
        tokenId: booking.id,
        action: 'booking_rescheduled',
      });
      res.json({ ok: true, booking });
    } catch (err) {
      if (err instanceof HttpError) {
        res.status(err.status).json({ error: err.message });
        return;
      }
      res.status(500).json({ error: 'Failed to reschedule booking.' });
    }
  });

  app.post('/api/customer/favourites/toggle', requireAuth, requireRole('customer'), (req: AuthenticatedRequest, res) => {
    try {
      const favouriteSalonIds = vault.toggleCustomerFavourite(req.principal!, String(req.body?.salonId || ''));
      res.json({ ok: true, favouriteSalonIds });
    } catch (err) {
      if (err instanceof HttpError) {
        res.status(err.status).json({ error: err.message });
        return;
      }
      res.status(500).json({ error: 'Failed to update favourites.' });
    }
  });

  app.post('/api/customer/visits/consent', requireAuth, requireRole('customer'), (req: AuthenticatedRequest, res) => {
    try {
      const visitSharingConsent = vault.updateCustomerConsent(req.principal!, Boolean(req.body?.consent));
      res.json({ ok: true, visitSharingConsent });
    } catch (err) {
      if (err instanceof HttpError) {
        res.status(err.status).json({ error: err.message });
        return;
      }
      res.status(500).json({ error: 'Failed to update privacy consent.' });
    }
  });

  app.post('/api/customer/visits/checkin', requireAuth, requireRole('customer'), (req: AuthenticatedRequest, res) => {
    try {
      const visit = vault.customerCheckIn(
        req.principal!,
        String(req.body?.bookingId || ''),
        req.body?.method === 'staff_confirmed' ? 'staff_confirmed' : 'qr_code'
      );
      broadcastSalonTelemetry(visit.salonId);
      res.json({ ok: true, visit });
    } catch (err) {
      if (err instanceof HttpError) {
        res.status(err.status).json({ error: err.message });
        return;
      }
      res.status(500).json({ error: 'Failed to check in.' });
    }
  });

  app.patch('/api/customer/profile', requireAuth, requireRole('customer'), (req: AuthenticatedRequest, res) => {
    try {
      const user = vault.updateCustomerProfile(req.principal!, req.body || {});
      res.json({ ok: true, user });
    } catch (err) {
      if (err instanceof HttpError) {
        res.status(err.status).json({ error: err.message });
        return;
      }
      res.status(500).json({ error: 'Failed to update customer profile.' });
    }
  });

  app.post('/api/customer/favourites/services/toggle', requireAuth, requireRole('customer'), (req: AuthenticatedRequest, res) => {
    try {
      const favouriteServiceIds = vault.toggleCustomerFavouriteService(req.principal!, String(req.body?.serviceId || ''));
      res.json({ ok: true, favouriteServiceIds });
    } catch (err) {
      if (err instanceof HttpError) {
        res.status(err.status).json({ error: err.message });
        return;
      }
      res.status(500).json({ error: 'Failed to update favourite services.' });
    }
  });

  app.post('/api/customer/payments/:paymentId/pay', requireAuth, requireRole('customer'), (req: AuthenticatedRequest, res) => {
    try {
      const result = vault.payCustomerPendingPayment(req.principal!, String(req.params.paymentId), req.body || {});
      res.json({ ok: true, ...result });
    } catch (err) {
      if (err instanceof HttpError) {
        res.status(err.status).json({ error: err.message });
        return;
      }
      res.status(500).json({ error: 'Failed to process online payment.' });
    }
  });

  app.get('/api/customer/support', requireAuth, requireRole('customer'), (req: AuthenticatedRequest, res) => {
    try {
      const tickets = vault.getCustomerSupportTickets(req.principal!);
      res.json({ ok: true, tickets });
    } catch (err) {
      if (err instanceof HttpError) {
        res.status(err.status).json({ error: err.message });
        return;
      }
      res.status(500).json({ error: 'Failed to load support tickets.' });
    }
  });

  app.post('/api/customer/support', requireAuth, requireRole('customer'), (req: AuthenticatedRequest, res) => {
    try {
      const ticket = vault.createCustomerSupportTicket(req.principal!, req.body || {});
      res.status(201).json({ ok: true, ticket });
    } catch (err) {
      if (err instanceof HttpError) {
        res.status(err.status).json({ error: err.message });
        return;
      }
      res.status(500).json({ error: 'Failed to submit support ticket.' });
    }
  });

  app.post('/api/customer/reviews', requireAuth, requireRole('customer'), (req: AuthenticatedRequest, res) => {
    try {
      const result = vault.submitCustomerReview(req.principal!, req.body || {});
      res.status(201).json({ ok: true, ...result });
    } catch (err) {
      if (err instanceof HttpError) {
        res.status(err.status).json({ error: err.message });
        return;
      }
      res.status(500).json({ error: 'Failed to submit review.' });
    }
  });

  app.post('/api/customer/notifications/:notificationId/read', requireAuth, requireRole('customer'), (req: AuthenticatedRequest, res) => {
    try {
      vault.markCustomerNotificationRead(req.principal!, String(req.params.notificationId));
      res.json({ ok: true });
    } catch (err) {
      if (err instanceof HttpError) {
        res.status(err.status).json({ error: err.message });
        return;
      }
      res.status(500).json({ error: 'Failed to update notification.' });
    }
  });

  // ==================== SALON OWNER TENANT ROUTES (STRICT SALON RLS) ====================
  app.get('/api/owner/salons/:salonId/dashboard', requireAuth, requireRole('owner'), (req: AuthenticatedRequest, res) => {
    try {
      res.json(vault.getOwnerDashboardData(req.principal!, String(req.params.salonId)));
    } catch (err) {
      if (err instanceof HttpError) {
        res.status(err.status).json({ error: err.message });
        return;
      }
      res.status(500).json({ error: 'Failed to load salon owner dashboard.' });
    }
  });

  app.get('/api/owner/salons/:salonId/export', requireAuth, requireRole('owner'), (req: AuthenticatedRequest, res) => {
    try {
      res.json(vault.exportOwnerSalonReport(req.principal!, String(req.params.salonId)));
    } catch (err) {
      if (err instanceof HttpError) {
        res.status(err.status).json({ error: err.message });
        return;
      }
      res.status(500).json({ error: 'Failed to export salon data.' });
    }
  });

  app.post('/api/owner/salons/:salonId/camera-telemetry', requireAuth, requireRole('owner'), (req: AuthenticatedRequest, res) => {
    try {
      const salonId = String(req.params.salonId);
      const telemetry = vault.updateOwnerCameraTelemetry(req.principal!, salonId, req.body || {});
      broadcastSalonTelemetry(salonId);
      res.json({ ok: true, telemetry });
    } catch (err) {
      if (err instanceof HttpError) {
        res.status(err.status).json({ error: err.message });
        return;
      }
      res.status(500).json({ error: 'Failed to publish salon camera telemetry.' });
    }
  });

  app.post('/api/owner/salons/:salonId/bookings/:tokenId/accept', requireAuth, requireRole('owner'), (req: AuthenticatedRequest, res) => {
    try {
      const salonId = String(req.params.salonId);
      const token = vault.acceptOwnerBooking(req.principal!, salonId, String(req.params.tokenId));
      broadcastSalonTelemetry(salonId);
      broadcastSalonBookingUpdate(salonId, token.id);
      broadcastUserBookingEvent({
        salonId,
        customerId: token.customerId,
        tokenId: token.id,
        action: 'booking_accepted',
      });
      res.json({ ok: true, token });
    } catch (err) {
      if (err instanceof HttpError) {
        res.status(err.status).json({ error: err.message });
        return;
      }
      res.status(500).json({ error: 'Failed to accept appointment.' });
    }
  });

  app.post('/api/owner/salons/:salonId/bookings/:tokenId/reject', requireAuth, requireRole('owner'), (req: AuthenticatedRequest, res) => {
    try {
      const salonId = String(req.params.salonId);
      const token = vault.rejectOwnerBooking(
        req.principal!,
        salonId,
        String(req.params.tokenId),
        req.body?.reason ? String(req.body.reason) : undefined
      );
      broadcastSalonTelemetry(salonId);
      broadcastSalonBookingUpdate(salonId, token.id);
      broadcastUserBookingEvent({
        salonId,
        customerId: token.customerId,
        tokenId: token.id,
        action: 'booking_rejected',
      });
      res.json({ ok: true, token });
    } catch (err) {
      if (err instanceof HttpError) {
        res.status(err.status).json({ error: err.message });
        return;
      }
      res.status(500).json({ error: 'Failed to reject appointment.' });
    }
  });

  app.post('/api/owner/salons/:salonId/bookings/:tokenId/status', requireAuth, requireRole('owner'), (req: AuthenticatedRequest, res) => {
    try {
      const salonId = String(req.params.salonId);
      const token = vault.updateOwnerBookingStatus(
        req.principal!,
        salonId,
        String(req.params.tokenId),
        req.body?.status
      );
      broadcastSalonTelemetry(salonId);
      broadcastSalonBookingUpdate(salonId, token.id);
      broadcastUserBookingEvent({
        salonId,
        customerId: token.customerId,
        tokenId: token.id,
        action: 'booking_status_updated',
      });
      res.json({ ok: true, token });
    } catch (err) {
      if (err instanceof HttpError) {
        res.status(err.status).json({ error: err.message });
        return;
      }
      res.status(500).json({ error: 'Failed to update booking status.' });
    }
  });

  // ==================== ZOVIA FACE VERIFICATION AI (OWNER & PRIVACY ROUTES) ====================
  app.get('/api/owner/salons/:salonId/face-templates', requireAuth, requireRole('owner'), (req: AuthenticatedRequest, res) => {
    try {
      const salonId = String(req.params.salonId);
      const templates = vault.getOwnerFaceTemplates(req.principal!, salonId);
      res.json({ ok: true, templates });
    } catch (err) {
      if (err instanceof HttpError) {
        res.status(err.status).json({ error: err.message });
        return;
      }
      res.status(500).json({ error: 'Failed to load enrolled face verification templates.' });
    }
  });

  app.post('/api/owner/salons/:salonId/bookings/:tokenId/face-verification', requireAuth, requireRole('owner'), (req: AuthenticatedRequest, res) => {
    try {
      const salonId = String(req.params.salonId);
      const result = vault.recordOwnerFaceVerification(
        req.principal!,
        salonId,
        String(req.params.tokenId),
        req.body || {}
      );
      broadcastSalonTelemetry(salonId);
      broadcastSalonBookingUpdate(salonId, result.token.id);
      broadcastUserBookingEvent({
        salonId,
        customerId: result.token.customerId,
        tokenId: result.token.id,
        action: 'face_verification_updated',
      });
      res.json({ ok: true, ...result });
    } catch (err) {
      if (err instanceof HttpError) {
        res.status(err.status).json({ error: err.message });
        return;
      }
      res.status(500).json({ error: 'Failed to process face verification result.' });
    }
  });

  app.delete('/api/owner/salons/:salonId/bookings/:tokenId/face-data', requireAuth, requireRole('owner'), (req: AuthenticatedRequest, res) => {
    try {
      const salonId = String(req.params.salonId);
      const token = vault.deleteOwnerBookingFaceData(req.principal!, salonId, String(req.params.tokenId));
      broadcastSalonTelemetry(salonId);
      broadcastSalonBookingUpdate(salonId, token.id);
      broadcastUserBookingEvent({
        salonId,
        customerId: token.customerId,
        tokenId: token.id,
        action: 'face_data_deleted',
      });
      res.json({ ok: true, token });
    } catch (err) {
      if (err instanceof HttpError) {
        res.status(err.status).json({ error: err.message });
        return;
      }
      res.status(500).json({ error: 'Failed to purge booking biometric data.' });
    }
  });

  app.post('/api/owner/salons/:salonId/bookings/:tokenId/assign-staff', requireAuth, requireRole('owner'), (req: AuthenticatedRequest, res) => {
    try {
      const salonId = String(req.params.salonId);
      const result = vault.assignOwnerBookingStaff(
        req.principal!,
        salonId,
        String(req.params.tokenId),
        String(req.body?.staffId || ''),
        { autoAssign: Boolean(req.body?.autoAssign) }
      );
      broadcastSalonBookingUpdate(salonId, result.token.id);
      broadcastUserBookingEvent({
        salonId,
        customerId: result.token.customerId,
        tokenId: result.token.id,
        action: 'booking_staff_assigned',
      });
      res.json({
        ok: true,
        token: result.token,
        notification: result.notification,
        assignedStaff: result.assignedStaff,
      });
    } catch (err) {
      if (err instanceof HttpError) {
        res.status(err.status).json({ error: err.message });
        return;
      }
      res.status(500).json({ error: 'Failed to assign staff.' });
    }
  });

  app.post('/api/owner/salons/:salonId/walkin', requireAuth, requireRole('owner'), (req: AuthenticatedRequest, res) => {
    try {
      const salonId = String(req.params.salonId);
      const token = vault.addOwnerWalkIn(req.principal!, salonId, req.body || {});
      const station =
        token.stationId && token.status === 'in_service'
          ? vault.getOwnerStations(req.principal!, salonId).find((st) => st.id === token.stationId)
          : undefined;
      broadcastSalonTelemetry(salonId);
      broadcastSalonBookingUpdate(salonId, token.id);
      broadcastUserBookingEvent({
        salonId,
        customerId: token.customerId,
        tokenId: token.id,
        action: 'walkin_created',
      });
      res.status(201).json({ ok: true, token, ...(station ? { station } : {}) });
    } catch (err) {
      if (err instanceof HttpError) {
        res.status(err.status).json({ error: err.message });
        return;
      }
      res.status(500).json({ error: 'Failed to register walk-in.' });
    }
  });

  app.post('/api/owner/salons/:salonId/stations/:stationId/:action', requireAuth, requireRole('owner'), (req: AuthenticatedRequest, res) => {
    try {
      const salonId = String(req.params.salonId);
      const stationId = String(req.params.stationId);
      const action = String(req.params.action) as 'start' | 'pause' | 'complete' | 'toggle';
      const priorCustomerId = vault
        .getOwnerStations(req.principal!, salonId)
        .find((st) => st.id === stationId)?.currentCustomerId;
      const station = vault.mutateOwnerStation(
        req.principal!,
        salonId,
        stationId,
        action,
        req.body || {}
      );
      broadcastSalonTelemetry(salonId);
      if (action === 'start' || action === 'complete') {
        const tokenId = String(req.body?.tokenId || station.id);
        broadcastSalonBookingUpdate(salonId, tokenId);
        broadcastUserBookingEvent({
          salonId,
          customerId: station.currentCustomerId || priorCustomerId,
          tokenId,
          action: `station_${action}`,
        });
      }
      res.json({ ok: true, station });
    } catch (err) {
      if (err instanceof HttpError) {
        res.status(err.status).json({ error: err.message });
        return;
      }
      res.status(500).json({ error: 'Failed to update station.' });
    }
  });

  app.post('/api/owner/salons/:salonId/visits/checkin', requireAuth, requireRole('owner'), (req: AuthenticatedRequest, res) => {
    try {
      const salonId = String(req.params.salonId);
      const visit = vault.ownerCheckInVisit(req.principal!, salonId, req.body || {});
      broadcastSalonTelemetry(salonId);
      res.json({ ok: true, visit });
    } catch (err) {
      if (err instanceof HttpError) {
        res.status(err.status).json({ error: err.message });
        return;
      }
      res.status(500).json({ error: 'Failed to check in visitor.' });
    }
  });

  app.post('/api/owner/salons/:salonId/visits/:visitId/checkout', requireAuth, requireRole('owner'), (req: AuthenticatedRequest, res) => {
    try {
      const salonId = String(req.params.salonId);
      const visit = vault.ownerCheckOutVisit(
        req.principal!,
        salonId,
        String(req.params.visitId),
        req.body?.staffName
      );
      broadcastSalonTelemetry(salonId);
      res.json({ ok: true, visit });
    } catch (err) {
      if (err instanceof HttpError) {
        res.status(err.status).json({ error: err.message });
        return;
      }
      res.status(500).json({ error: 'Failed to check out visitor.' });
    }
  });

  app.post('/api/owner/salons/:salonId/services', requireAuth, requireRole('owner'), (req: AuthenticatedRequest, res) => {
    try {
      const service = vault.upsertOwnerService(req.principal!, String(req.params.salonId), req.body || {});
      res.json({ ok: true, service });
    } catch (err) {
      if (err instanceof HttpError) {
        res.status(err.status).json({ error: err.message });
        return;
      }
      res.status(500).json({ error: 'Failed to save service.' });
    }
  });

  app.delete('/api/owner/salons/:salonId/services/:serviceId', requireAuth, requireRole('owner'), (req: AuthenticatedRequest, res) => {
    try {
      vault.deleteOwnerService(req.principal!, String(req.params.salonId), String(req.params.serviceId));
      res.json({ ok: true });
    } catch (err) {
      if (err instanceof HttpError) {
        res.status(err.status).json({ error: err.message });
        return;
      }
      res.status(500).json({ error: 'Failed to delete service.' });
    }
  });

  app.post('/api/owner/salons/:salonId/staff', requireAuth, requireRole('owner'), (req: AuthenticatedRequest, res) => {
    try {
      const staff = vault.upsertOwnerStaff(req.principal!, String(req.params.salonId), req.body || {});
      res.json({ ok: true, staff });
    } catch (err) {
      if (err instanceof HttpError) {
        res.status(err.status).json({ error: err.message });
        return;
      }
      res.status(500).json({ error: 'Failed to save staff member.' });
    }
  });

  app.delete('/api/owner/salons/:salonId/staff/:staffId', requireAuth, requireRole('owner'), (req: AuthenticatedRequest, res) => {
    try {
      vault.deleteOwnerStaff(req.principal!, String(req.params.salonId), String(req.params.staffId));
      res.json({ ok: true });
    } catch (err) {
      if (err instanceof HttpError) {
        res.status(err.status).json({ error: err.message });
        return;
      }
      res.status(500).json({ error: 'Failed to delete staff member.' });
    }
  });

  app.post('/api/owner/salons/:salonId/staff/:staffId/attendance', requireAuth, requireRole('owner'), (req: AuthenticatedRequest, res) => {
    try {
      const action = req.body?.action;
      if (!['checkin', 'checkout', 'break_start', 'break_end'].includes(action)) {
        res.status(400).json({ error: 'Invalid attendance action.' });
        return;
      }
      const result = vault.recordStaffAttendance(
        req.principal!,
        String(req.params.salonId),
        String(req.params.staffId),
        action
      );
      res.json({ ok: true, ...result });
    } catch (err) {
      if (err instanceof HttpError) {
        res.status(err.status).json({ error: err.message });
        return;
      }
      res.status(500).json({ error: 'Failed to record staff attendance.' });
    }
  });

  app.post('/api/owner/salons/:salonId/staff/leaves', requireAuth, requireRole('owner'), (req: AuthenticatedRequest, res) => {
    try {
      const result = vault.createStaffLeaveRequest(
        req.principal!,
        String(req.params.salonId),
        req.body || {}
      );
      res.status(201).json({ ok: true, ...result });
    } catch (err) {
      if (err instanceof HttpError) {
        res.status(err.status).json({ error: err.message });
        return;
      }
      res.status(500).json({ error: 'Failed to submit leave request.' });
    }
  });

  app.post('/api/owner/salons/:salonId/staff/leaves/:leaveId/review', requireAuth, requireRole('owner'), (req: AuthenticatedRequest, res) => {
    try {
      const result = vault.reviewStaffLeaveRequest(
        req.principal!,
        String(req.params.salonId),
        String(req.params.leaveId),
        req.body?.decision,
        req.body?.ownerNote
      );
      res.json({ ok: true, ...result });
    } catch (err) {
      if (err instanceof HttpError) {
        res.status(err.status).json({ error: err.message });
        return;
      }
      res.status(500).json({ error: 'Failed to review leave request.' });
    }
  });

  app.post('/api/owner/salons/:salonId/staff/:staffId/emergency-reassign', requireAuth, requireRole('owner'), (req: AuthenticatedRequest, res) => {
    try {
      const result = vault.emergencyReassignStaff(
        req.principal!,
        String(req.params.salonId),
        String(req.params.staffId),
        {
          reason: req.body?.reason,
          date: req.body?.date,
        }
      );
      res.json({ ok: true, ...result });
    } catch (err) {
      if (err instanceof HttpError) {
        res.status(err.status).json({ error: err.message });
        return;
      }
      res.status(500).json({ error: 'Failed to run emergency staff reassignment.' });
    }
  });

  app.post('/api/owner/salons/:salonId/staff/:staffId/break-reminder', requireAuth, requireRole('owner'), (req: AuthenticatedRequest, res) => {
    try {
      const result = vault.updateStaffBreakAndRemind(
        req.principal!,
        String(req.params.salonId),
        String(req.params.staffId),
        {
          breakSchedule: req.body?.breakSchedule,
          triggerReminder: Boolean(req.body?.triggerReminder),
        }
      );
      res.json({ ok: true, ...result });
    } catch (err) {
      if (err instanceof HttpError) {
        res.status(err.status).json({ error: err.message });
        return;
      }
      res.status(500).json({ error: 'Failed to update break schedule or reminder.' });
    }
  });

  app.post('/api/owner/salons/:salonId/staff/feedback', requireAuth, requireRole('owner'), (req: AuthenticatedRequest, res) => {
    try {
      const feedback = vault.createStaffFeedback(
        req.principal!,
        String(req.params.salonId),
        req.body || {}
      );
      res.status(201).json({ ok: true, feedback });
    } catch (err) {
      if (err instanceof HttpError) {
        res.status(err.status).json({ error: err.message });
        return;
      }
      res.status(500).json({ error: 'Failed to submit private staff feedback.' });
    }
  });

  app.post('/api/owner/salons/:salonId/staff/feedback/:feedbackId/acknowledge', requireAuth, requireRole('owner'), (req: AuthenticatedRequest, res) => {
    try {
      const feedback = vault.acknowledgeStaffFeedback(
        req.principal!,
        String(req.params.salonId),
        String(req.params.feedbackId),
        req.body?.ownerReply
      );
      res.json({ ok: true, feedback });
    } catch (err) {
      if (err instanceof HttpError) {
        res.status(err.status).json({ error: err.message });
        return;
      }
      res.status(500).json({ error: 'Failed to acknowledge staff feedback.' });
    }
  });

  app.post('/api/owner/salons/:salonId/offers', requireAuth, requireRole('owner'), (req: AuthenticatedRequest, res) => {
    try {
      const offer = vault.addOwnerOffer(req.principal!, String(req.params.salonId), req.body || {});
      res.status(201).json({ ok: true, offer });
    } catch (err) {
      if (err instanceof HttpError) {
        res.status(err.status).json({ error: err.message });
        return;
      }
      res.status(500).json({ error: 'Failed to create offer.' });
    }
  });

  app.post('/api/owner/salons/:salonId/offers/:offerId/toggle', requireAuth, requireRole('owner'), (req: AuthenticatedRequest, res) => {
    try {
      const offer = vault.toggleOwnerOffer(req.principal!, String(req.params.salonId), String(req.params.offerId));
      res.json({ ok: true, offer });
    } catch (err) {
      if (err instanceof HttpError) {
        res.status(err.status).json({ error: err.message });
        return;
      }
      res.status(500).json({ error: 'Failed to toggle offer.' });
    }
  });

  app.delete('/api/owner/salons/:salonId/offers/:offerId', requireAuth, requireRole('owner'), (req: AuthenticatedRequest, res) => {
    try {
      vault.deleteOwnerOffer(req.principal!, String(req.params.salonId), String(req.params.offerId));
      res.json({ ok: true });
    } catch (err) {
      if (err instanceof HttpError) {
        res.status(err.status).json({ error: err.message });
        return;
      }
      res.status(500).json({ error: 'Failed to delete offer.' });
    }
  });

  app.post('/api/owner/salons/:salonId/gallery', requireAuth, requireRole('owner'), (req: AuthenticatedRequest, res) => {
    try {
      const photo = vault.addOwnerGalleryPhoto(req.principal!, String(req.params.salonId), req.body || {});
      res.status(201).json({ ok: true, photo });
    } catch (err) {
      if (err instanceof HttpError) {
        res.status(err.status).json({ error: err.message });
        return;
      }
      res.status(500).json({ error: 'Failed to upload gallery photo.' });
    }
  });

  app.delete('/api/owner/salons/:salonId/gallery/:photoId', requireAuth, requireRole('owner'), (req: AuthenticatedRequest, res) => {
    try {
      vault.deleteOwnerGalleryPhoto(req.principal!, String(req.params.salonId), String(req.params.photoId));
      res.json({ ok: true });
    } catch (err) {
      if (err instanceof HttpError) {
        res.status(err.status).json({ error: err.message });
        return;
      }
      res.status(500).json({ error: 'Failed to remove gallery photo.' });
    }
  });

  app.post('/api/owner/salons/:salonId/inventory', requireAuth, requireRole('owner'), (req: AuthenticatedRequest, res) => {
    try {
      const result = vault.upsertOwnerInventory(req.principal!, String(req.params.salonId), req.body || {});
      res.json({ ok: true, item: result.item, alertNotification: result.alertNotification });
    } catch (err) {
      if (err instanceof HttpError) {
        res.status(err.status).json({ error: err.message });
        return;
      }
      res.status(500).json({ error: 'Failed to save inventory item.' });
    }
  });

  app.delete('/api/owner/salons/:salonId/inventory/:itemId', requireAuth, requireRole('owner'), (req: AuthenticatedRequest, res) => {
    try {
      vault.deleteOwnerInventory(req.principal!, String(req.params.salonId), String(req.params.itemId));
      res.json({ ok: true });
    } catch (err) {
      if (err instanceof HttpError) {
        res.status(err.status).json({ error: err.message });
        return;
      }
      res.status(500).json({ error: 'Failed to delete inventory item.' });
    }
  });

  app.post('/api/owner/salons/:salonId/payments/:paymentId/status', requireAuth, requireRole('owner'), (req: AuthenticatedRequest, res) => {
    try {
      const payment = vault.updateOwnerPaymentStatus(
        req.principal!,
        String(req.params.salonId),
        String(req.params.paymentId),
        req.body?.status
      );
      res.json({ ok: true, payment });
    } catch (err) {
      if (err instanceof HttpError) {
        res.status(err.status).json({ error: err.message });
        return;
      }
      res.status(500).json({ error: 'Failed to update payment status.' });
    }
  });

  app.post('/api/owner/salons/:salonId/holidays', requireAuth, requireRole('owner'), (req: AuthenticatedRequest, res) => {
    try {
      const result = vault.addOwnerHoliday(
        req.principal!,
        String(req.params.salonId),
        String(req.body?.date || ''),
        String(req.body?.reason || '')
      );
      res.status(201).json({ ok: true, ...result });
    } catch (err) {
      if (err instanceof HttpError) {
        res.status(err.status).json({ error: err.message });
        return;
      }
      res.status(500).json({ error: 'Failed to add salon holiday.' });
    }
  });

  app.delete('/api/owner/salons/:salonId/holidays/:holidayId', requireAuth, requireRole('owner'), (req: AuthenticatedRequest, res) => {
    try {
      const result = vault.deleteOwnerHoliday(
        req.principal!,
        String(req.params.salonId),
        String(req.params.holidayId)
      );
      res.json({ ok: true, ...result });
    } catch (err) {
      if (err instanceof HttpError) {
        res.status(err.status).json({ error: err.message });
        return;
      }
      res.status(500).json({ error: 'Failed to delete salon holiday.' });
    }
  });

  app.get('/api/owner/salons/:salonId/support', requireAuth, requireRole('owner'), (req: AuthenticatedRequest, res) => {
    try {
      const tickets = vault.getOwnerSupportTickets(req.principal!, String(req.params.salonId));
      res.json({ ok: true, tickets });
    } catch (err) {
      if (err instanceof HttpError) {
        res.status(err.status).json({ error: err.message });
        return;
      }
      res.status(500).json({ error: 'Failed to load partner support tickets.' });
    }
  });

  app.post('/api/owner/salons/:salonId/support', requireAuth, requireRole('owner'), (req: AuthenticatedRequest, res) => {
    try {
      const ticket = vault.createOwnerSupportTicket(req.principal!, String(req.params.salonId), req.body || {});
      res.status(201).json({ ok: true, ticket });
    } catch (err) {
      if (err instanceof HttpError) {
        res.status(err.status).json({ error: err.message });
        return;
      }
      res.status(500).json({ error: 'Failed to submit partner support ticket.' });
    }
  });

  app.post('/api/owner/salons/:salonId/customer-meta', requireAuth, requireRole('owner'), (req: AuthenticatedRequest, res) => {
    try {
      const meta = vault.upsertOwnerCustomerMeta(req.principal!, String(req.params.salonId), req.body || {});
      res.json({ ok: true, meta });
    } catch (err) {
      if (err instanceof HttpError) {
        res.status(err.status).json({ error: err.message });
        return;
      }
      res.status(500).json({ error: 'Failed to save customer preference notes.' });
    }
  });

  app.post('/api/owner/salons/:salonId/profile', requireAuth, requireRole('owner'), (req: AuthenticatedRequest, res) => {
    try {
      const salonId = String(req.params.salonId);
      const salon = vault.updateOwnerSalonProfile(req.principal!, salonId, req.body || {});
      const stations = vault.getOwnerStations(req.principal!, salonId);
      broadcastSalonTelemetry(salonId);
      res.json({ ok: true, salon, stations });
    } catch (err) {
      if (err instanceof HttpError) {
        res.status(err.status).json({ error: err.message });
        return;
      }
      res.status(500).json({ error: 'Failed to update salon profile.' });
    }
  });

  app.post('/api/owner/salons/:salonId/reviews/:reviewId/reply', requireAuth, requireRole('owner'), (req: AuthenticatedRequest, res) => {
    try {
      const review = vault.replyOwnerReview(
        req.principal!,
        String(req.params.salonId),
        String(req.params.reviewId),
        String(req.body?.replyText || '')
      );
      res.json({ ok: true, review });
    } catch (err) {
      if (err instanceof HttpError) {
        res.status(err.status).json({ error: err.message });
        return;
      }
      res.status(500).json({ error: 'Failed to reply to review.' });
    }
  });

  app.post('/api/owner/salons/:salonId/notifications/read', requireAuth, requireRole('owner'), (req: AuthenticatedRequest, res) => {
    try {
      vault.markOwnerNotificationsRead(req.principal!, String(req.params.salonId));
      res.json({ ok: true });
    } catch (err) {
      if (err instanceof HttpError) {
        res.status(err.status).json({ error: err.message });
        return;
      }
      res.status(500).json({ error: 'Failed to mark notifications as read.' });
    }
  });

  // ==================== AUTHORIZED ADMIN PRIVACY AUDIT ====================
  app.get('/api/admin/privacy-audit', requireAuth, requireRole('admin'), (req: AuthenticatedRequest, res) => {
    try {
      res.json({ ok: true, audit: vault.getAdminPrivacyAudit(req.principal!) });
    } catch (err) {
      if (err instanceof HttpError) {
        res.status(err.status).json({ error: err.message });
        return;
      }
      res.status(500).json({ error: 'Failed to fetch privacy audit.' });
    }
  });

  // Return JSON 404 for unknown /api routes rather than falling through to HTML
  app.use('/api', (_req, res) => {
    res.status(404).json({ error: 'Protected API endpoint not found.' });
  });

  return app;
}

async function startServer() {
  const app = createApiApp();
  const isProd = process.env.NODE_ENV === 'production';

  if (!isProd) {
    const { createServer: createViteServer } = await import('vite');
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distDir = path.join(process.cwd(), 'dist');
    app.use(express.static(distDir));
    app.get('*', (_req, res) => {
      const indexFile = path.join(distDir, 'index.html');
      if (fs.existsSync(indexFile)) {
        res.sendFile(indexFile);
      } else {
        res.status(404).send('Build output not found.');
      }
    });
  }

  const port = Number(process.env.PORT || 3000);
  app.listen(port, '0.0.0.0', () => {
    console.log(`ZOVIA Privacy Shield server listening on http://0.0.0.0:${port}`);
  });
}

const isEntrypoint =
  typeof process.argv[1] === 'string' &&
  import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href;

if (isEntrypoint) {
  startServer().catch((err) => {
    console.error('Failed to start ZOVIA server:', err);
    process.exit(1);
  });
}
