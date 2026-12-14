export type CorrelationIdentity = {
  id: string;
  name: string;
  status: 'active' | 'suspended' | 'inactive';
  permissions: string[];
  ipAddresses?: string[];
};

export type WafAttack = {
  remoteIp: string;
  blocked: boolean;
  path?: string;
  reason?: string;
};

export type CspmChange = {
  resource: string;
  kind: 'changed' | 'new' | 'missing';
  actorIdentityId?: string;
  requiredPermission?: string;
};

/**
 * Correlate a WAF attack to identities (DurtScope) AND give the blocked-IP context: an IP that
 * already fell into a honeypot is itself signal, even when no identity matches. The returned
 * `action` is:
 *  - 'revoke-active-matches' when the IP maps to an active identity and the request was blocked
 *  - 'observe' when there's no identity match - this is NOT "nothing happened", it means the
 *    attacker isn't a known identity (external scan / no DurtScope provider connected). The
 *    blockedIp context tells the UI the IP is already known-malicious.
 */
export function correlateWafAttack(attack: WafAttack, identities: CorrelationIdentity[], blockedIpContext?: { isBlocked: boolean; reason?: string | null }) {
  const matches = identities.filter((identity) => identity.ipAddresses?.includes(attack.remoteIp));
  return {
    attack,
    matches,
    blockedIp: blockedIpContext ?? null,
    action: attack.blocked && matches.some((identity) => identity.status === 'active') ? 'revoke-active-matches' as const : 'observe',
  };
}

export function correlateGuardianChange(change: CspmChange, identities: CorrelationIdentity[]) {
  const matches = identities.filter((identity) => {
    if (change.actorIdentityId && identity.id === change.actorIdentityId) return true;
    if (!change.requiredPermission) return false;
    return identity.permissions.some((permission) => permission.toLowerCase() === change.requiredPermission?.toLowerCase());
  });

  return {
    change,
    matches,
    action: matches.length ? 'audit-identity' as const : 'unattributed-change' as const,
  };
}
