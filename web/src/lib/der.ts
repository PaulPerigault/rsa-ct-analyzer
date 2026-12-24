// Minimal strict PEM and DER reader for RSA public keys. It does not validate certificates.
import { PRIVATE_KEY_BLOCK, PRIVATE_KEY_MESSAGE } from './private-key.ts';

export const MAX_TEXT_BYTES = 1024 * 1024;

const TYPES = ['CERTIFICATE', 'PUBLIC KEY', 'RSA PUBLIC KEY'] as const;
export type BlockType = (typeof TYPES)[number];

export interface RsaKey {
  type: BlockType;
  /** Big-endian, without a leading zero: the bytes of Go's `N.Bytes()`. */
  modulus: Uint8Array;
  exponent: number;
}

/** An error whose message is meant for the page. */
export class InputError extends Error {}

const INTEGER = 0x02;
const BIT_STRING = 0x03;
const NULL = 0x05;
const OID = 0x06;
const SEQUENCE = 0x30;
const VERSION = 0xa0;
const RSA_ENCRYPTION = '2a864886f70d010101';
const EC_PUBLIC_KEY = '2a8648ce3d0201';

const bad = (why = 'truncated or malformed DER') => new InputError(why);

/** Reads the elements of one DER value in order. */
class Reader {
  private offset = 0;
  private readonly bytes: Uint8Array;

  constructor(bytes: Uint8Array) {
    this.bytes = bytes;
  }

  get done(): boolean {
    return this.offset === this.bytes.length;
  }

  peek(): number | undefined {
    return this.bytes[this.offset];
  }

  private byte(): number {
    const value = this.bytes[this.offset++];
    if (value === undefined) throw bad();
    return value;
  }

  private length(): number {
    const first = this.byte();
    if (first < 0x80) return first;
    const count = first & 0x7f;
    // 0 is the indefinite form, and no input under 1 MB needs more than 3 bytes.
    if (count === 0 || count > 3) throw bad();
    let length = 0;
    for (let i = 0; i < count; i++) length = length * 256 + this.byte();
    if (length < 0x80 || length < 256 ** (count - 1)) throw bad();
    return length;
  }

  any(): { tag: number; value: Uint8Array } {
    const tag = this.byte();
    if ((tag & 0x1f) === 0x1f) throw bad();
    const length = this.length();
    if (length > this.bytes.length - this.offset) throw bad();
    const value = this.bytes.subarray(this.offset, this.offset + length);
    this.offset += length;
    return { tag, value };
  }

  read(tag: number): Uint8Array {
    const element = this.any();
    if (element.tag !== tag) throw bad();
    return element.value;
  }

  end(): void {
    if (!this.done) throw bad('trailing data after the DER structure');
  }
}

/** The content of a sequence that fills `der` exactly. */
function whole(der: Uint8Array): Reader {
  const outer = new Reader(der);
  const content = outer.read(SEQUENCE);
  outer.end();
  return new Reader(content);
}

/** A positive integer in its shortest form, without the sign byte. */
function positive(value: Uint8Array): Uint8Array {
  const [first, second = 0] = value;
  if (first === undefined || first >= 0x80) throw bad('negative or empty integer in the key');
  if (first !== 0) return value;
  if (value.length === 1) throw bad('zero integer in the key');
  if (second < 0x80) throw bad();
  return value.subarray(1);
}

function rsaPublicKey(der: Uint8Array): { modulus: Uint8Array; exponent: number } {
  const key = whole(der);
  const modulus = positive(key.read(INTEGER));
  let exponent = 0;
  for (const byte of positive(key.read(INTEGER))) {
    exponent = exponent * 256 + byte;
    if (exponent > Number.MAX_SAFE_INTEGER) throw bad('the public exponent is too large');
  }
  key.end();
  return { modulus, exponent };
}

const hex = (bytes: Uint8Array) =>
  Array.from(bytes, (byte) => byte.toString(16).padStart(2, '0')).join('');

/** `spki` is the content of a SubjectPublicKeyInfo. */
function subjectPublicKeyInfo(spki: Uint8Array) {
  const info = new Reader(spki);
  const algorithm = new Reader(info.read(SEQUENCE));
  const oid = hex(algorithm.read(OID));
  if (oid === EC_PUBLIC_KEY) throw bad('this is an EC key, only RSA keys are checked');
  if (oid !== RSA_ENCRYPTION) throw bad('not an rsaEncryption key, only RSA keys are checked');
  if (algorithm.read(NULL).length !== 0) throw bad();
  algorithm.end();
  const bits = info.read(BIT_STRING);
  info.end();
  if (bits[0] !== 0) throw bad();
  return rsaPublicKey(bits.subarray(1));
}

/** Walks a certificate down to its SubjectPublicKeyInfo. */
function certificate(der: Uint8Array) {
  const cert = whole(der);
  const tbs = new Reader(cert.read(SEQUENCE));
  cert.read(SEQUENCE); // signatureAlgorithm
  cert.read(BIT_STRING); // signatureValue
  cert.end();
  if (tbs.peek() === VERSION) tbs.any();
  tbs.read(INTEGER); // serialNumber
  // signature, issuer, validity, subject
  for (let i = 0; i < 4; i++) tbs.read(SEQUENCE);
  const spki = tbs.read(SEQUENCE);
  while (!tbs.done) tbs.any(); // unique IDs and extensions
  return subjectPublicKeyInfo(spki);
}

export function parseDer(type: BlockType, der: Uint8Array): RsaKey {
  if (type === 'CERTIFICATE') return { type, ...certificate(der) };
  if (type === 'RSA PUBLIC KEY') return { type, ...rsaPublicKey(der) };
  const outer = new Reader(der);
  const spki = outer.read(SEQUENCE);
  outer.end();
  return { type, ...subjectPublicKeyInfo(spki) };
}

function base64(body: string): Uint8Array {
  const text = body.replace(/[\t\n\r ]/g, '');
  if (text.length === 0 || text.length % 4 !== 0 || !/^[A-Za-z0-9+/]*={0,2}$/.test(text)) {
    throw bad('bad base64');
  }
  return Uint8Array.from(atob(text), (char) => char.charCodeAt(0));
}

function block(type: string, body: string): RsaKey {
  const known = TYPES.find((name) => name === type);
  if (!known) throw bad(`unknown block type "${type.slice(0, 40)}"`);
  return parseDer(known, base64(body));
}

/** Every key of a text made of PEM blocks and blank space. Throws `InputError` only. */
export function parsePem(text: string): RsaKey[] {
  if (PRIVATE_KEY_BLOCK.test(text)) throw new InputError(PRIVATE_KEY_MESSAGE);
  if (text.length > MAX_TEXT_BYTES || new TextEncoder().encode(text).length > MAX_TEXT_BYTES) {
    throw new InputError('The text is over 1 MB.');
  }
  const pattern = /\s*-----BEGIN ([A-Z0-9 ]+)-----([^-]*)-----END \1-----/y;
  const keys: RsaKey[] = [];
  let end = 0;
  for (let match = pattern.exec(text); match; match = pattern.exec(text)) {
    end = pattern.lastIndex;
    try {
      keys.push(block(match[1] ?? '', match[2] ?? ''));
    } catch (error) {
      if (!(error instanceof InputError)) throw error;
      throw new InputError(`Block ${keys.length + 1}: ${error.message}.`);
    }
  }
  if (text.slice(end).trim() !== '') {
    throw new InputError('Text outside a complete PEM block: check the BEGIN and END lines.');
  }
  if (keys.length === 0) throw new InputError('Paste at least one PEM block.');
  return keys;
}
