import { z } from 'zod';
import { ROLES } from '../config/rbac.js';

export const userIdParamSchema = z.object({
  userId: z.string().uuid('Invalid user identifier.'),
});

export const updateUserRoleSchema = z
  .object({
    role: z.enum(ROLES, {
      error: 'Role must be one of Admin, Manager, Employee, or Auditor.',
    }),
  })
  .strict();

export const updateUserStatusSchema = z
  .object({
    isActive: z.boolean({
      error: 'isActive must be a boolean.',
    }),
  })
  .strict();
