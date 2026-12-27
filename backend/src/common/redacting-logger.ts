/**
 * Zero-secret redacting logger (mirrors Android/iOS RedactingLogger).
 * Never emits tokens, secrets, OTPs, private keys, recovery keys, or raw ciphertexts.
 */
const REDACTED_KEYS = new Set([
  'secret',
  'clientsecret',
  'client_secret',
  'webhooksecret',
  'webhook_secret',
  'token',
  'enrollmenttoken',
  'enrollment_token',
  'authorization',
  'pushtoken',
  'push_token',
  'otp',
  'totp',
  'hotp',
  'passphrase',
  'password',
  'recoverykey',
  'recovery_key',
  'privatekey',
  'private_key',
  'ciphertext',
  'ciphertext_b64',
  'wrapped_vmk_b64',
  'signature',
]);

const SECRET_PATTERNS: RegExp[] = [
  /otpauth(?:-migration)?:\/\/\S+/gi,
  /Bearer\s+[A-Za-z0-9._\-~+/]+=*/gi,
  /\b[0-9a-fA-F]{64}\b/g,
];

export function redactString(input: string): string {
  let out = input;
  for (const pattern of SECRET_PATTERNS) {
    out = out.replace(pattern, '[REDACTED]');
  }
  return out;
}

export function redactObject(value: unknown, depth = 0): unknown {
  if (depth > 6 || value === null || value === undefined) {
    return value;
  }
  if (typeof value === 'string') {
    return redactString(value);
  }
  if (typeof value === 'number' || typeof value === 'boolean') {
    return value;
  }
  if (Array.isArray(value)) {
    return value.map((item) => redactObject(item, depth + 1));
  }
  if (typeof value === 'object') {
    const out: Record<string, unknown> = {};
    for (const [key, val] of Object.entries(value as Record<string, unknown>)) {
      if (REDACTED_KEYS.has(key.toLowerCase())) {
        out[key] = '[REDACTED]';
      } else {
        out[key] = redactObject(val, depth + 1);
      }
    }
    return out;
  }
  return '[UNSERIALIZABLE]';
}

export class RedactingLogger {
  constructor(private readonly context: string) {}

  info(message: string, meta?: Record<string, unknown>): void {
    this.emit('INFO', message, meta);
  }

  warn(message: string, meta?: Record<string, unknown>): void {
    this.emit('WARN', message, meta);
  }

  error(message: string, meta?: Record<string, unknown>): void {
    this.emit('ERROR', message, meta);
  }

  private emit(level: string, message: string, meta?: Record<string, unknown>): void {
    const record = {
      ts: new Date().toISOString(),
      level,
      ctx: this.context,
      msg: redactString(message),
      ...(meta ? { meta: redactObject(meta) } : {}),
    };
    process.stdout.write(`${JSON.stringify(record)}\n`);
  }
}
