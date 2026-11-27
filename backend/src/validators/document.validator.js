import { z } from 'zod';

const CONTROL_CHARS_REGEX = /[\u0000-\u001F\u007F]/;

export const documentIdParamSchema = z.object({
  documentId: z.string().uuid('Invalid document identifier.'),
});

export const uploadDocumentBodySchema = z.object({
  title: z
    .string()
    .trim()
    .min(1, 'Document title cannot be empty.')
    .max(255, 'Document title must be 255 characters or fewer.')
    .refine((val) => !CONTROL_CHARS_REGEX.test(val), {
      message: 'Document title contains invalid characters.',
    })
    .optional(),
});
