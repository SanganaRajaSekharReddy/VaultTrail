export const ROLES = Object.freeze(['Admin', 'Manager', 'Employee', 'Auditor']);

export const ROLE_PERMISSIONS = Object.freeze({
  Admin: Object.freeze([
    'users:list',
    'users:manage_role',
    'users:manage_status',
    'documents:read_own',
    'documents:upload',
    'documents:approve',
    'documents:share_manage',
    'audit:read',
    'audit:verify',
    'security:monitor',
  ]),
  Manager: Object.freeze([
    'documents:read_own',
    'documents:upload',
    'documents:approve',
    'documents:share_manage',
  ]),
  Employee: Object.freeze([
    'documents:read_own',
    'documents:upload',
    'documents:share_manage',
  ]),
  Auditor: Object.freeze([
    'audit:read',
    'audit:verify',
    'security:monitor',
  ]),
});

export function isValidRole(role) {
  return typeof role === 'string' && ROLES.includes(role);
}

/**
 * Returns the explicit list of permissions granted to a role (deny-by-default).
 */
export function getPermissionsForRole(role) {
  if (!isValidRole(role)) {
    return [];
  }
  return [...ROLE_PERMISSIONS[role]];
}

/**
 * Checks whether a role is explicitly granted a permission (deny-by-default).
 */
export function hasPermission(role, permission) {
  if (!isValidRole(role) || typeof permission !== 'string') {
    return false;
  }
  return ROLE_PERMISSIONS[role].includes(permission);
}
