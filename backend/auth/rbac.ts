import { APIGatewayProxyEvent } from 'aws-lambda';

export type Role = 'admin' | 'operator' | 'viewer';

export interface AuthContext {
  userId: string;
  role: Role;
  loginId: string;
  name: string;
}

export const ROLE_PERMISSIONS: Record<Role, Set<string>> = {
  admin: new Set([
    'GET_RESOURCES',
    'POST_BULK_USERS',
    'POST_BULK_STUDENTS',
    'POST_BULK_GUARDIANS',
    'POST_BULK_CHANNELS',
    'POST_BULK_ABSENCES',
    'POST_BULK_CLASS_SLOTS',
    'POST_BULK_MATCHING_RESULTS',
    'POST_BULK_SUBSTITUTIONS',
    'POST_BULK_TRIAL_LESSONS',
    'POST_BULK_CHILD_RECORDS',
    'POST_BULK_FOLLOW_CONTACTS',
    'POST_BULK_TUITION_STATUS',
    'POST_BULK_AUDIT_LOGS',
    'POST_BULK_SUBSTITUTE_SLOTS',
  ]),
  operator: new Set([
    'GET_RESOURCES',
    'POST_BULK_USERS',
    'POST_BULK_STUDENTS',
    'POST_BULK_GUARDIANS',
    'POST_BULK_CHANNELS',
    'POST_BULK_ABSENCES',
    'POST_BULK_CLASS_SLOTS',
    'POST_BULK_MATCHING_RESULTS',
    'POST_BULK_SUBSTITUTIONS',
    'POST_BULK_TRIAL_LESSONS',
    'POST_BULK_CHILD_RECORDS',
    'POST_BULK_FOLLOW_CONTACTS',
    'POST_BULK_TUITION_STATUS',
    'POST_BULK_AUDIT_LOGS',
    'POST_BULK_SUBSTITUTE_SLOTS',
  ]),
  viewer: new Set([
    'GET_RESOURCES',
  ]),
};

export function extractAuthContext(event: APIGatewayProxyEvent): AuthContext | null {
  const authHeader = event.headers?.Authorization || event.headers?.authorization;
  if (!authHeader) return null;

  try {
    const token = authHeader.replace('Bearer ', '');
    const decoded = JSON.parse(Buffer.from(token, 'base64').toString('utf-8'));
    return {
      userId: decoded.userId,
      role: decoded.role as Role,
      loginId: decoded.loginId,
      name: decoded.name,
    };
  } catch {
    return null;
  }
}

export function hasPermission(role: Role, action: string): boolean {
  return ROLE_PERMISSIONS[role]?.has(action) ?? false;
}

export function requirePermission(role: Role, action: string): void {
  if (!hasPermission(role, action)) {
    throw new ForbiddenError(`Role ${role} does not have permission for ${action}`);
  }
}

export class AuthError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'AuthError';
  }
}

export class ForbiddenError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'ForbiddenError';
  }
}