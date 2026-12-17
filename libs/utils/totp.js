const crypto = require('node:crypto');

const ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

const encodeBase32 = buffer => {
  let bits = 0;
  let value = 0;
  let output = '';
  for (const byte of buffer) {
    value = (value << 8) | byte;
    bits += 8;
    while (bits >= 5) {
      output += ALPHABET[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) {
    output += ALPHABET[(value << (5 - bits)) & 31];
  }
  return output;
};

const decodeBase32 = input => {
  const clean = String(input).replace(/=+$/g, '').replace(/\s/g, '').toUpperCase();
  let bits = 0;
  let value = 0;
  const bytes = [];
  for (const char of clean) {
    const index = ALPHABET.indexOf(char);
    if (index < 0) {
      throw new Error('invalid base32');
    }
    value = (value << 5) | index;
    bits += 5;
    if (bits >= 8) {
      bytes.push((value >>> (bits - 8)) & 255);
      bits -= 8;
    }
  }
  return Buffer.from(bytes);
};

const hotp = (secret, counter) => {
  const buffer = Buffer.alloc(8);
  buffer.writeBigUInt64BE(BigInt(counter));
  const hmac = crypto.createHmac('sha1', secret).update(buffer).digest();
  const offset = hmac[hmac.length - 1] & 0xf;
  const binary = hmac.readUInt32BE(offset) & 0x7fffffff;
  return String(binary % 1000000).padStart(6, '0');
};

const currentStep = (now = Date.now()) => Math.floor(now / 30000);

/** 允许前后各 1 步。返回命中的时间步，失败返回 null。lastStep 及更早的步不能再用。 */
const matchTotp = (secret, code, { lastStep = null, now = Date.now(), window = 1 } = {}) => {
  const step = currentStep(now);
  const normalized = String(code || '').trim();
  const previous = lastStep === null || lastStep === undefined || lastStep === '' ? null : BigInt(lastStep);
  for (let delta = -window; delta <= window; delta += 1) {
    const candidate = BigInt(step + delta);
    if (previous !== null && candidate <= previous) {
      continue;
    }
    const expected = hotp(secret, candidate);
    const left = Buffer.from(expected);
    const right = Buffer.from(normalized.padStart(6, '0').slice(0, 6));
    if (left.length === right.length && crypto.timingSafeEqual(left, right)) {
      return candidate.toString();
    }
  }
  return null;
};

const otpauthUrl = ({ issuer, account, secret, image }) => {
  const label = `${encodeURIComponent(issuer)}:${encodeURIComponent(account)}`;
  const query = new URLSearchParams({ secret, issuer, algorithm: 'SHA1', digits: '6', period: '30' });
  if (image) {
    query.set('image', image);
  }
  return `otpauth://totp/${label}?${query.toString()}`;
};

module.exports = { encodeBase32, decodeBase32, hotp, currentStep, matchTotp, otpauthUrl };
