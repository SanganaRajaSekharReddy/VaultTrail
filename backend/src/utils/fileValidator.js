import crypto from 'node:crypto';
import path from 'node:path';

export const MAX_DOCUMENT_SIZE_BYTES = 10 * 1024 * 1024; // 10 MB

export const ALLOWED_FILE_TYPES = Object.freeze({
  '.pdf': {
    extension: 'pdf',
    mimeType: 'application/pdf',
    acceptedClientMimes: new Set(['application/pdf', 'application/x-pdf']),
  },
  '.docx': {
    extension: 'docx',
    mimeType: 'application/vnd.openxmlformats-officedocument.wordprocessingml.document',
    acceptedClientMimes: new Set([
      'application/vnd.openxmlformats-officedocument.wordprocessingml.document',
      'application/zip',
      'application/octet-stream',
    ]),
  },
  '.txt': {
    extension: 'txt',
    mimeType: 'text/plain',
    acceptedClientMimes: new Set(['text/plain']),
  },
  '.png': {
    extension: 'png',
    mimeType: 'image/png',
    acceptedClientMimes: new Set(['image/png']),
  },
  '.jpg': {
    extension: 'jpg',
    mimeType: 'image/jpeg',
    acceptedClientMimes: new Set(['image/jpeg', 'image/jpg', 'image/pjpeg']),
  },
  '.jpeg': {
    extension: 'jpeg',
    mimeType: 'image/jpeg',
    acceptedClientMimes: new Set(['image/jpeg', 'image/jpg', 'image/pjpeg']),
  },
});

const CONTROL_CHARS_REGEX = /[\u0000-\u001F\u007F]/;

function makeValidationError(message, code = 'INVALID_FILE') {
  const err = new Error(message);
  err.code = code;
  err.status = 400;
  return err;
}

/**
 * Validates and sanitizes a client-supplied filename against path traversal
 * and control characters, returning a safe base filename.
 */
export function sanitizeDocumentFilename(rawFilename) {
  if (typeof rawFilename !== 'string') {
    throw makeValidationError('Filename is required.', 'INVALID_FILENAME');
  }

  const trimmed = rawFilename.trim();
  if (
    trimmed.length === 0 ||
    trimmed.length > 255 ||
    trimmed.includes('..') ||
    trimmed.includes('/') ||
    trimmed.includes('\\') ||
    CONTROL_CHARS_REGEX.test(trimmed)
  ) {
    throw makeValidationError('Filename contains invalid characters or path traversal.', 'INVALID_FILENAME');
  }

  const base = path.basename(trimmed);
  if (!base || base !== trimmed) {
    throw makeValidationError('Invalid filename.', 'INVALID_FILENAME');
  }

  return base;
}

/**
 * Checks common executable magic headers to block disguised binaries/scripts.
 */
export function hasExecutableSignature(buffer) {
  if (buffer.length < 2) return false;

  // Windows PE / DOS MZ executable
  if (buffer[0] === 0x4d && buffer[1] === 0x5a) return true;
  // Linux ELF binary
  if (
    buffer.length >= 4 &&
    buffer[0] === 0x7f &&
    buffer[1] === 0x45 &&
    buffer[2] === 0x4c &&
    buffer[3] === 0x46
  ) {
    return true;
  }
  // Mach-O / Java class
  if (
    buffer.length >= 4 &&
    ((buffer[0] === 0xca && buffer[1] === 0xfe && buffer[2] === 0xba && buffer[3] === 0xbe) ||
      (buffer[0] === 0xfe && buffer[1] === 0xed && buffer[2] === 0xfa && buffer[3] === 0xce) ||
      (buffer[0] === 0xfe && buffer[1] === 0xed && buffer[2] === 0xfa && buffer[3] === 0xcf) ||
      (buffer[0] === 0xcf && buffer[1] === 0xfa && buffer[2] === 0xed && buffer[3] === 0xfe))
  ) {
    return true;
  }
  // Unix script shebang (#!)
  if (buffer[0] === 0x23 && buffer[1] === 0x21) return true;

  return false;
}

function isValidPdf(buffer) {
  if (buffer.length < 10) return false;
  const header = buffer.subarray(0, 5).toString('ascii');
  if (header !== '%PDF-') return false;
  const tail = buffer.subarray(Math.max(0, buffer.length - 2048)).toString('latin1');
  return tail.includes('%%EOF');
}

function isValidPng(buffer) {
  if (buffer.length < 24) return false;
  const pngSig = [0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a];
  for (let i = 0; i < pngSig.length; i++) {
    if (buffer[i] !== pngSig[i]) return false;
  }
  // First chunk after 8-byte signature + 4-byte length must be IHDR
  return buffer.subarray(12, 16).toString('ascii') === 'IHDR';
}

function isValidJpeg(buffer) {
  if (buffer.length < 4) return false;
  if (buffer[0] !== 0xff || buffer[1] !== 0xd8 || buffer[2] !== 0xff) {
    return false;
  }
  // Verify JPEG End-of-Image marker (FF D9) near the end of the buffer
  const tail = buffer.subarray(Math.max(0, buffer.length - 64));
  for (let i = tail.length - 2; i >= 0; i--) {
    if (tail[i] === 0xff && tail[i + 1] === 0xd9) {
      return true;
    }
  }
  return false;
}

/**
 * Inspects ZIP local file headers & central directory filenames inside a buffer
 * to confirm a DOCX upload is a real OOXML Word package (contains [Content_Types].xml and word/).
 */
function isValidDocxZip(buffer) {
  if (buffer.length < 30) return false;
  // ZIP local file header PK\x03\x04
  if (buffer[0] !== 0x50 || buffer[1] !== 0x4b || buffer[2] !== 0x03 || buffer[3] !== 0x04) {
    return false;
  }

  let hasContentTypes = false;
  let hasWordPart = false;

  // Scan local file headers and central directory headers for entry filenames
  let offset = 0;
  while (offset + 30 <= buffer.length) {
    const sig = buffer.readUInt32LE(offset);
    if (sig === 0x04034b50) {
      // Local file header
      const nameLen = buffer.readUInt16LE(offset + 26);
      const extraLen = buffer.readUInt16LE(offset + 28);
      const compSize = buffer.readUInt32LE(offset + 18);
      const nameStart = offset + 30;
      if (nameStart + nameLen > buffer.length) break;
      const entryName = buffer.subarray(nameStart, nameStart + nameLen).toString('utf8');
      if (entryName === '[Content_Types].xml') hasContentTypes = true;
      if (entryName.startsWith('word/')) hasWordPart = true;
      const nextOffset = nameStart + nameLen + extraLen + compSize;
      if (nextOffset <= offset) break;
      offset = nextOffset;
      continue;
    }

    // Fallback scan across central directory entries (PK\x01\x02)
    break;
  }

  if (hasContentTypes && hasWordPart) {
    return true;
  }

  // Scan central directory records if data descriptors (compSize === 0) were used
  let cdIdx = buffer.indexOf(Buffer.from([0x50, 0x4b, 0x01, 0x02]));
  while (cdIdx !== -1 && cdIdx + 46 <= buffer.length) {
    const nameLen = buffer.readUInt16LE(cdIdx + 28);
    const extraLen = buffer.readUInt16LE(cdIdx + 30);
    const commentLen = buffer.readUInt16LE(cdIdx + 32);
    const nameStart = cdIdx + 46;
    if (nameStart + nameLen > buffer.length) break;
    const entryName = buffer.subarray(nameStart, nameStart + nameLen).toString('utf8');
    if (entryName === '[Content_Types].xml') hasContentTypes = true;
    if (entryName.startsWith('word/')) hasWordPart = true;
    const nextCd = nameStart + nameLen + extraLen + commentLen;
    if (nextCd <= cdIdx) break;
    cdIdx = buffer.readUInt32LE(nextCd) === 0x02014b50 ? nextCd : -1;
  }

  return hasContentTypes && hasWordPart;
}

function isValidPlainText(buffer) {
  if (buffer.length === 0) return false;

  for (let i = 0; i < buffer.length; i++) {
    const byte = buffer[i];
    if (byte === 0x00) return false; // NUL byte indicates binary file
    if (byte < 0x20 && byte !== 0x09 && byte !== 0x0a && byte !== 0x0d) {
      return false; // Disallow binary control characters
    }
  }

  let text;
  try {
    text = new TextDecoder('utf-8', { fatal: true }).decode(buffer);
  } catch {
    return false;
  }

  // Block active HTML/script/PHP payloads disguised as .txt
  const sample = text.slice(0, 4096).toLowerCase();
  if (
    sample.includes('<script') ||
    sample.includes('<?php') ||
    sample.includes('<!doctype html') ||
    sample.includes('<html')
  ) {
    return false;
  }

  return true;
}

/**
 * Validates uploaded file buffer, filename, size, MIME consistency,
 * and binary magic-byte signatures, returning canonical metadata and SHA-256 digest.
 */
export function validateDocumentUpload({ originalname, mimetype, buffer }) {
  if (!Buffer.isBuffer(buffer) || buffer.length === 0) {
    throw makeValidationError('Uploaded file cannot be empty.', 'EMPTY_FILE');
  }

  if (buffer.length > MAX_DOCUMENT_SIZE_BYTES) {
    const err = new Error('Uploaded file exceeds the 10 MB maximum size limit.');
    err.code = 'FILE_TOO_LARGE';
    err.status = 413;
    throw err;
  }

  const safeFilename = sanitizeDocumentFilename(originalname);
  const ext = path.extname(safeFilename).toLowerCase();
  const typeRule = ALLOWED_FILE_TYPES[ext];

  if (!typeRule) {
    throw makeValidationError(
      'Unsupported file type. Allowed formats: PDF, DOCX, TXT, PNG, and JPEG.',
      'UNSUPPORTED_FILE_TYPE'
    );
  }

  if (hasExecutableSignature(buffer)) {
    throw makeValidationError(
      'Executable or script files are strictly prohibited.',
      'EXECUTABLE_BLOCKED'
    );
  }

  if (
    typeof mimetype === 'string' &&
    mimetype.trim().length > 0 &&
    !typeRule.acceptedClientMimes.has(mimetype.trim().toLowerCase())
  ) {
    throw makeValidationError(
      'Declared file MIME type does not match the file extension.',
      'MIME_MISMATCH'
    );
  }

  let signatureValid = false;
  switch (ext) {
    case '.pdf':
      signatureValid = isValidPdf(buffer);
      break;
    case '.png':
      signatureValid = isValidPng(buffer);
      break;
    case '.jpg':
    case '.jpeg':
      signatureValid = isValidJpeg(buffer);
      break;
    case '.docx':
      signatureValid = isValidDocxZip(buffer);
      break;
    case '.txt':
      signatureValid = isValidPlainText(buffer);
      break;
    default:
      signatureValid = false;
  }

  if (!signatureValid) {
    throw makeValidationError(
      'File binary signature or content failed validation for the requested file format.',
      'INVALID_FILE_SIGNATURE'
    );
  }

  const sha256Hash = crypto.createHash('sha256').update(buffer).digest('hex');

  return {
    originalFilename: safeFilename,
    extension: typeRule.extension,
    mimeType: typeRule.mimeType,
    sizeBytes: buffer.length,
    sha256Hash,
  };
}

/**
 * Generates a non-guessable private storage object key with zero user-supplied names.
 */
export function generateStorageObjectPath(extension) {
  const safeExt = String(extension || '').replace(/[^a-z0-9]/gi, '').toLowerCase();
  const uuid = crypto.randomUUID();
  const randHex = crypto.randomBytes(16).toString('hex');
  return `vault/${uuid}/${randHex}.${safeExt}`;
}
