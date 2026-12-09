import {
  createHash,
  createHmac,
  generateKeyPairSync,
  randomUUID,
  sign as cryptoSign,
  timingSafeEqual,
  verify as cryptoVerify,
} from 'node:crypto';
import type { SigningConfig } from '../types.js';
import { canonicalJson } from './canonical.js';

export function sha256(data: string | Buffer): string {
  return createHash('sha256').update(data).digest('hex');
}

export function hashValue(value: unknown): string {
  return sha256(canonicalJson(value));
}

export function hmacSha256(payload: string, secret: string | Buffer): string {
  return createHmac('sha256', secret).update(payload).digest('hex');
}

export function safeEqualHex(a: string, b: string): boolean {
  if (a.length !== b.length) {
    return false;
  }
  const bufA = Buffer.from(a, 'utf8');
  const bufB = Buffer.from(b, 'utf8');
  if (bufA.length !== bufB.length) {
    return false;
  }
  return timingSafeEqual(bufA, bufB);
}

export function signPayload(payload: string, config: SigningConfig): {
  signature: string;
  algorithm: 'hmac-sha256' | 'ed25519';
} {
  const algorithm = config.algorithm ?? 'hmac-sha256';
  if (algorithm === 'ed25519') {
    const sig = cryptoSign(null, Buffer.from(payload, 'utf8'), config.secret).toString('base64url');
    return { signature: sig, algorithm: 'ed25519' };
  }
  return {
    signature: hmacSha256(payload, config.secret),
    algorithm: 'hmac-sha256',
  };
}

export function verifySignature(
  payload: string,
  signature: string,
  config: {
    algorithm?: 'hmac-sha256' | 'ed25519';
    secret?: string | Buffer;
    publicKey?: string | Buffer;
  },
): boolean {
  const algorithm = config.algorithm ?? 'hmac-sha256';
  try {
    if (algorithm === 'ed25519') {
      const key = config.publicKey ?? config.secret;
      if (!key) return false;
      return cryptoVerify(
        null,
        Buffer.from(payload, 'utf8'),
        key,
        Buffer.from(signature, 'base64url'),
      );
    }
    if (!config.secret) return false;
    const expected = hmacSha256(payload, config.secret);
    return safeEqualHex(expected, signature);
  } catch {
    return false;
  }
}

export function generateEd25519KeyPair(): { privateKey: string; publicKey: string } {
  const { privateKey, publicKey } = generateKeyPairSync('ed25519', {
    privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
    publicKeyEncoding: { type: 'spki', format: 'pem' },
  });
  return { privateKey, publicKey };
}

export function generateId(prefix: string): string {
  return `${prefix}_${randomUUID().replace(/-/g, '')}`;
}
