export type OrgRole = 'owner' | 'admin' | 'analyst' | 'viewer';

export type OrgPermission =
  | 'scans:run'
  | 'scans:read'
  | 'reports:export'
  | 'ioc:write'
  | 'api_keys:manage'
  | 'members:manage'
  | 'billing:manage'
  | 'audit:read'
  | 'org:settings';

export type ApiKeyScope =
  | 'scan:url'
  | 'scan:phishing'
  | 'scan:malware'
  | 'threat_intel:lookup'
  | 'reports:read';

export const ALL_ORG_ROLES: readonly OrgRole[] = ['owner', 'admin', 'analyst', 'viewer'];
export const ALL_API_KEY_SCOPES: readonly ApiKeyScope[] = [
  'scan:url',
  'scan:phishing',
  'scan:malware',
  'threat_intel:lookup',
  'reports:read',
];

const ROLE_RANK: Record<OrgRole, number> = {
  viewer: 1,
  analyst: 2,
  admin: 3,
  owner: 4,
};

const ROLE_PERMISSIONS: Record<OrgRole, ReadonlySet<OrgPermission>> = {
  viewer: new Set(['scans:read', 'reports:export']),
  analyst: new Set(['scans:read', 'scans:run', 'reports:export', 'ioc:write']),
  admin: new Set([
    'scans:read',
    'scans:run',
    'reports:export',
    'ioc:write',
    'api_keys:manage',
    'members:manage',
    'audit:read',
    'org:settings',
  ]),
  owner: new Set([
    'scans:read',
    'scans:run',
    'reports:export',
    'ioc:write',
    'api_keys:manage',
    'members:manage',
    'billing:manage',
    'audit:read',
    'org:settings',
  ]),
};

export function hasOrgPermission(role: OrgRole | null | undefined, permission: OrgPermission): boolean {
  if (!role) return false;
  const set = ROLE_PERMISSIONS[role];
  return Boolean(set && set.has(permission));
}

export function canAssignOrgRole(actorRole: OrgRole, targetCurrentRole: OrgRole | null, nextRole: OrgRole): boolean {
  if (!hasOrgPermission(actorRole, 'members:manage')) return false;
  // Non-owners cannot grant or revoke owner role
  if (actorRole !== 'owner') {
    if (nextRole === 'owner') return false;
    if (targetCurrentRole === 'owner') return false;
    if (ROLE_RANK[nextRole] >= ROLE_RANK[actorRole] && targetCurrentRole !== nextRole) {
      return nextRole === 'admin';
    }
  }
  return true;
}

export function canRemoveOrgMember(
  actorRole: OrgRole,
  targetRole: OrgRole,
  ownerCount: number,
): { allowed: boolean; reason?: string } {
  if (!hasOrgPermission(actorRole, 'members:manage')) {
    return { allowed: false, reason: 'You do not have permission to manage organization members.' };
  }
  if (targetRole === 'owner') {
    if (actorRole !== 'owner') {
      return { allowed: false, reason: 'Only an organization owner can remove another owner.' };
    }
    if (ownerCount <= 1) {
      return { allowed: false, reason: 'Cannot remove the last remaining owner of the organization.' };
    }
  }
  return { allowed: true };
}

export function validateApiKeyScopes(scopes: unknown): ApiKeyScope[] {
  if (!Array.isArray(scopes)) return [];
  const allowed = new Set<string>(ALL_API_KEY_SCOPES);
  const unique = new Set<ApiKeyScope>();
  for (const item of scopes) {
    if (typeof item === 'string' && allowed.has(item)) {
      unique.add(item as ApiKeyScope);
    }
  }
  return Array.from(unique);
}

export const API_KEY_PREFIX_REGEX = /^cg_live_[a-f0-9]{8,12}$/;
export const API_KEY_FULL_REGEX = /^cg_live_[a-f0-9]{32}$/;
