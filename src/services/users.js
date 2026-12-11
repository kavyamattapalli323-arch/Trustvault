'use strict';

const bcrypt = require('bcrypt');
const defaultDb = require('../db/pool');

const BCRYPT_ROUNDS = 12;
// Precomputed dummy bcrypt hash so missing-user logins still spend bcrypt verification time.
const DUMMY_PASSWORD_HASH =
  '$2b$12$C6UzMDM.H6dfI/f/IKxGhuObW4G8lQ3G5e1S0o7G8P5jH1s6u9W1W';

const EMAIL_REGEX = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

function normalizeEmail(rawEmail) {
  return typeof rawEmail === 'string' ? rawEmail.trim().toLowerCase() : '';
}

function validateSignupInput(rawEmail, rawPassword) {
  const email = normalizeEmail(rawEmail);
  if (!email || email.length > 254 || !EMAIL_REGEX.test(email)) {
    return { error: 'Please enter a valid email address.' };
  }

  if (typeof rawPassword !== 'string' || rawPassword.length < 10) {
    return { error: 'Password must be at least 10 characters long.' };
  }

  if (Buffer.byteLength(rawPassword, 'utf8') > 72) {
    return { error: 'Password must be 72 bytes or fewer.' };
  }

  return { email, password: rawPassword };
}

function createUsersService(db = defaultDb) {
  async function createUser({ email: rawEmail, password: rawPassword }) {
    const validated = validateSignupInput(rawEmail, rawPassword);
    if (validated.error) {
      const err = new Error(validated.error);
      err.code = 'VALIDATION_ERROR';
      throw err;
    }

    const passwordHash = await bcrypt.hash(validated.password, BCRYPT_ROUNDS);

    try {
      // Role is intentionally hardcoded to 'user' and cannot be chosen at signup.
      const { rows } = await db.query(
        `INSERT INTO users (email, password_hash, role)
         VALUES ($1, $2, 'user')
         RETURNING id, email, role, created_at`,
        [validated.email, passwordHash]
      );
      return rows[0];
    } catch (err) {
      if (err && err.code === '23505') {
        const dupErr = new Error('An account with this email already exists.');
        dupErr.code = 'EMAIL_EXISTS';
        throw dupErr;
      }
      throw err;
    }
  }

  async function authenticateUser({ email: rawEmail, password: rawPassword }) {
    const email = normalizeEmail(rawEmail);
    const password = typeof rawPassword === 'string' ? rawPassword : '';

    if (!email || !password || Buffer.byteLength(password, 'utf8') > 72) {
      await bcrypt.compare(password || 'invalid', DUMMY_PASSWORD_HASH);
      return null;
    }

    const { rows } = await db.query(
      'SELECT id, email, password_hash, role FROM users WHERE email = $1',
      [email]
    );

    const user = rows[0];
    if (!user) {
      await bcrypt.compare(password, DUMMY_PASSWORD_HASH);
      return null;
    }

    const matches = await bcrypt.compare(password, user.password_hash);
    if (!matches) {
      return null;
    }

    return {
      id: user.id,
      email: user.email,
      role: user.role,
    };
  }

  return {
    createUser,
    authenticateUser,
  };
}

module.exports = {
  createUsersService,
  normalizeEmail,
  validateSignupInput,
};
