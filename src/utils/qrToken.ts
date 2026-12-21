import crypto from 'crypto';

export interface HandoffQrToken {
  deliveryId: string;
  expiresAt: number;
  nonce: string;
  signature: string;
  version?: 1 | 2;
}

export type QrTokenErrorCode =
  | 'invalid_format'
  | 'invalid_signature'
  | 'expired'
  | 'revoked'
  | 'unsupported_version';

export class QrTokenError extends Error {
  readonly code: QrTokenErrorCode;
  constructor(code: QrTokenErrorCode, message: string) {
    super(message);
    this.name = 'QrTokenError';
    this.code = code;
  }
}

export interface VerifyQrTokenOptions {
  now?: number;
  isRevoked?: (claims: { deliveryId: string; nonce: string; tokenHash: string }) => boolean;
}

export function getQrTokenTtlSeconds(): number {
  const ttl = Number(process.env.QR_TOKEN_TTL_SECONDS ?? '1800');
  if (!Number.isInteger(ttl) || ttl < 1 || ttl > 86400) {
    throw new Error('QR_TOKEN_TTL_SECONDS must be an integer between 1 and 86400');
  }
  return ttl;
}

export function getQrTokenSecret(): string {
  const secret = process.env.QR_TOKEN_SECRET ?? process.env.JWT_SECRET ?? '';
  if (secret.length < 16) throw new Error('QR_TOKEN_SECRET must contain at least 16 characters');
  return secret;
}

function sign(version: 1 | 2, deliveryId: string, expiresAt: number, nonce: string): string {
  const payload =
    version === 2
      ? `v2:${deliveryId}:${expiresAt}:${nonce}`
      : `${deliveryId}:${expiresAt}:${nonce}`;
  return crypto.createHmac('sha256', getQrTokenSecret()).update(payload).digest('hex');
}

export function generateQrToken(
  deliveryId: string,
  now = Date.now(),
  nonce = crypto.randomUUID(),
): string {
  const expiresAt = now + getQrTokenTtlSeconds() * 1000;
  const version = 2 as const;
  const signature = sign(version, deliveryId, expiresAt, nonce);
  return Buffer.from(JSON.stringify({ deliveryId, expiresAt, nonce, signature, version })).toString(
    'base64url',
  );
}

export function hashQrToken(token: string): string {
  return crypto.createHash('sha256').update(token).digest('hex');
}

export function verifyQrToken(
  token: string,
  options: VerifyQrTokenOptions = {},
): { deliveryId: string; expiresAt: number; nonce: string; version: 1 | 2 } {
  let decoded: HandoffQrToken;
  try {
    decoded = JSON.parse(Buffer.from(token, 'base64url').toString('utf-8')) as HandoffQrToken;
  } catch {
    throw new QrTokenError('invalid_format', 'Invalid QR token format');
  }
  if (
    !decoded ||
    typeof decoded.deliveryId !== 'string' ||
    !decoded.deliveryId ||
    typeof decoded.expiresAt !== 'number' ||
    !Number.isFinite(decoded.expiresAt) ||
    typeof decoded.nonce !== 'string' ||
    !decoded.nonce ||
    typeof decoded.signature !== 'string'
  ) {
    throw new QrTokenError('invalid_format', 'Invalid QR token format');
  }
  const version = decoded.version ?? 1;
  if (version !== 1 && version !== 2) {
    throw new QrTokenError(
      'unsupported_version',
      `Unsupported QR token version: ${String(version)}`,
    );
  }
  const expected = sign(version, decoded.deliveryId, decoded.expiresAt, decoded.nonce);
  const actualBuffer = Buffer.from(decoded.signature, 'hex');
  const expectedBuffer = Buffer.from(expected, 'hex');
  if (
    actualBuffer.length !== expectedBuffer.length ||
    !crypto.timingSafeEqual(actualBuffer, expectedBuffer)
  ) {
    throw new QrTokenError('invalid_signature', 'Invalid QR token signature');
  }
  if (
    options.isRevoked?.({
      deliveryId: decoded.deliveryId,
      nonce: decoded.nonce,
      tokenHash: hashQrToken(token),
    })
  ) {
    throw new QrTokenError('revoked', 'QR token has been revoked');
  }
  const now = options.now ?? Date.now();
  if (now >= decoded.expiresAt) throw new QrTokenError('expired', 'QR token has expired');
  return {
    deliveryId: decoded.deliveryId,
    expiresAt: decoded.expiresAt,
    nonce: decoded.nonce,
    version,
  };
}
