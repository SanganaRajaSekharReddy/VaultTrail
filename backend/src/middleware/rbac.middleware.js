import { hasPermission, isValidRole } from '../config/rbac.js';

/**
 * Enforces server-side role authorization using deny-by-default semantics.
 * Returns 401 when unauthenticated and 403 when authenticated without an allowed role.
 */
export function requireRole(...allowedRoles) {
  const flatRoles = allowedRoles.flat();
  const allowedSet = new Set(flatRoles.filter((role) => isValidRole(role)));

  return function roleAuthorizationMiddleware(req, res, next) {
    if (!req.auth || !req.user) {
      return res.status(401).json({
        status: 'error',
        message: 'Authentication required.',
      });
    }

    const userRole = req.user.role;
    if (!isValidRole(userRole) || !allowedSet.has(userRole)) {
      return res.status(403).json({
        status: 'error',
        message: 'Forbidden: insufficient role permissions.',
      });
    }

    return next();
  };
}

/**
 * Enforces server-side granular permission checks using deny-by-default semantics.
 * Returns 401 when unauthenticated and 403 when any required permission is missing.
 */
export function requirePermission(...requiredPermissions) {
  const permissions = requiredPermissions.flat();

  return function permissionAuthorizationMiddleware(req, res, next) {
    if (!req.auth || !req.user) {
      return res.status(401).json({
        status: 'error',
        message: 'Authentication required.',
      });
    }

    if (permissions.length === 0) {
      return res.status(403).json({
        status: 'error',
        message: 'Forbidden: no permissions configured for this resource.',
      });
    }

    const userRole = req.user.role;
    const allowed = permissions.every((perm) => hasPermission(userRole, perm));

    if (!allowed) {
      return res.status(403).json({
        status: 'error',
        message: 'Forbidden: missing required permission.',
      });
    }

    return next();
  };
}

/**
 * Prevents users (including Admins) from modifying their own role or active status.
 */
export function preventSelfModification(getTargetUserId = (req) => req.params?.userId) {
  return function preventSelfModificationMiddleware(req, res, next) {
    if (!req.auth || !req.user) {
      return res.status(401).json({
        status: 'error',
        message: 'Authentication required.',
      });
    }

    const targetUserId = getTargetUserId(req);
    const normalizedTarget =
      typeof targetUserId === 'string' ? targetUserId.trim().toLowerCase() : '';
    const normalizedActor =
      typeof req.auth.userId === 'string' ? req.auth.userId.trim().toLowerCase() : '';

    if (normalizedTarget && normalizedTarget === normalizedActor) {
      return res.status(403).json({
        status: 'error',
        message: 'Forbidden: users cannot modify their own role or account status.',
      });
    }

    return next();
  };
}
