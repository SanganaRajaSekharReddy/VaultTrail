import { z } from 'zod';

const CONTROL_CHARS_REGEX = /[\u0000-\u001F\u007F]/;

export const grantPermissionSchema = z
  .object({
    userId: z.string().uuid('Invalid target user identifier.').optional(),
    email: z
      .string()
      .trim()
      .toLowerCase()
      .email('Please provide a valid recipient email.')
      .optional(),
    permissionLevel: z.enum(['read', 'write', 'manage']).default('read'),
    expiresInMinutes: z
      .number()
      .int()
      .min(5, 'Expiration must be at least 5 minutes.')
      .max(43200, 'Expiration cannot exceed 30 days (43200 minutes).')
      .optional(),
  })
  .strict()
  .refine((data) => Boolean(data.userId || data.email), {
    message: 'Either userId or email must be provided.',
  });

export const revokePermissionParamsSchema = z.object({
  documentId: z.string().uuid('Invalid document identifier.'),
  targetUserId: z.string().uuid('Invalid target user identifier.'),
});

export const createShareLinkSchema = z
  .object({
    label: z
      .string()
      .trim()
      .min(1, 'Label cannot be empty.')
      .max(120, 'Label must be 120 characters or fewer.')
      .refine((val) => !CONTROL_CHARS_REGEX.test(val), {
        message: 'Label contains invalid characters.',
      })
      .optional(),
    expiresInMinutes: z
      .number()
      .int()
      .min(5, 'Expiration must be at least 5 minutes.')
      .max(43200, 'Expiration cannot exceed 30 days (43200 minutes).')
      .default(60),
    maxAccessCount: z
      .number()
      .int()
      .min(1, 'Max access count must be at least 1.')
      .max(1000, 'Max access count cannot exceed 1000.')
      .optional(),
  })
  .strict();

export const shareLinkParamsSchema = z.object({
  documentId: z.string().uuid('Invalid document identifier.'),
  linkId: z.string().uuid('Invalid sharing link identifier.'),
});

export const shareTokenParamSchema = z.object({
  token: z
    .string()
    .trim()
    .regex(/^[0-9a-f]{64}$/i, 'Invalid share token format.'),
});
