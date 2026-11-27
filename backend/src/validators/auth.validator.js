import { z } from 'zod';
import { MAX_PASSWORD_BYTES, MIN_PASSWORD_LENGTH } from '../utils/password.js';

const CONTROL_CHARS_REGEX = /[\u0000-\u001F\u007F]/;

export const registerSchema = z
  .object({
    fullName: z
      .string({ required_error: 'Full name is required.' })
      .trim()
      .min(1, 'Full name is required.')
      .max(150, 'Full name must be 150 characters or fewer.')
      .refine((val) => !CONTROL_CHARS_REGEX.test(val), {
        message: 'Full name contains invalid characters.',
      }),
    email: z
      .string({ required_error: 'Email is required.' })
      .trim()
      .toLowerCase()
      .min(3, 'Email is required.')
      .max(254, 'Email must be 254 characters or fewer.')
      .email('Please provide a valid email address.'),
    password: z
      .string({ required_error: 'Password is required.' })
      .min(MIN_PASSWORD_LENGTH, `Password must be at least ${MIN_PASSWORD_LENGTH} characters.`)
      .refine((val) => val.trim().length > 0, {
        message: 'Password cannot consist only of whitespace.',
      })
      .refine((val) => Buffer.byteLength(val, 'utf8') <= MAX_PASSWORD_BYTES, {
        message: `Password must not exceed ${MAX_PASSWORD_BYTES} bytes.`,
      }),
  })
  .strict();

export const loginSchema = z
  .object({
    email: z
      .string({ required_error: 'Email is required.' })
      .trim()
      .toLowerCase()
      .min(3, 'Email is required.')
      .max(254, 'Email must be 254 characters or fewer.')
      .email('Please provide a valid email address.'),
    password: z
      .string({ required_error: 'Password is required.' })
      .min(1, 'Password is required.')
      .refine((val) => Buffer.byteLength(val, 'utf8') <= MAX_PASSWORD_BYTES, {
        message: `Password must not exceed ${MAX_PASSWORD_BYTES} bytes.`,
      }),
  })
  .strict();

/**
 * Normalizes an email address consistently for storage and lookup.
 */
export function normalizeEmail(email) {
  return typeof email === 'string' ? email.trim().toLowerCase() : '';
}
