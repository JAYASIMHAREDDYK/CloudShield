import { randomBytes } from 'node:crypto';
import { hash, verify } from '@node-rs/argon2';
import { SignJWT, jwtVerify } from 'jose';
import { z } from 'zod';
import { HttpError } from './http.js';

export const credentials = z.strictObject({
  email: z.email().max(254).transform(email => email.toLowerCase()),
  password: z.string().min(12).max(128),
});

const hashing = { memoryCost: 19456, timeCost: 2, parallelism: 1 };
let active = 0;
async function withHashSlot(work) {
  if (active >= 8) throw new HttpError(503, 'Authentication is busy. Retry shortly.');
  active++;
  try { return await work(); } finally { active--; }
}

export const hashPassword = password => withHashSlot(() => hash(password, hashing));
export const dummyHash = () => hashPassword(randomBytes(32).toString('hex'));
export const verifyPassword = (digest, password) => withHashSlot(() => verify(digest, password));

export function tokens(issuer, secret, ttl = 1800) {
  const key = new TextEncoder().encode(secret);
  if (key.length < 32) throw new Error('JWT key must be at least 32 bytes');
  return {
    async issue(subject) {
      const token = await new SignJWT({}).setProtectedHeader({ alg: 'HS256', typ: 'JWT' })
        .setIssuer(issuer).setAudience(issuer).setSubject(subject).setIssuedAt()
        .setExpirationTime(Math.floor(Date.now() / 1000) + ttl).sign(key);
      return { token, expiresIn: ttl };
    },
    async verify(token) {
      try {
        if (typeof token !== 'string' || token.length > 2048) throw new Error('Invalid token length');
        const { payload } = await jwtVerify(token, key, {
          algorithms: ['HS256'], issuer, audience: issuer, typ: 'JWT', requiredClaims: ['sub', 'exp', 'iat'],
        });
        if (typeof payload.sub !== 'string') throw new Error('Invalid subject');
        return payload;
      } catch {
        throw new HttpError(401, 'Authentication required');
      }
    },
  };
}

export function bearer(req) {
  const value = req.get('authorization');
  return value?.startsWith('Bearer ') ? value.slice(7) : undefined;
}
