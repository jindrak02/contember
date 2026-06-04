import { ClaimMapping, ClaimMappingMembership, ClaimMappingRule } from './ClaimMapping.js'

export type MappedMembership = {
	readonly project: string
	readonly role: string
	readonly variables: readonly { readonly name: string; readonly values: readonly string[] }[]
}

export type ClaimMappingResult = {
	/** Distinct global roles granted by all matching rules. */
	readonly roles: readonly string[]
	/** Memberships granted by all matching rules, keyed implicitly by (project, role). */
	readonly memberships: readonly MappedMembership[]
}

/**
 * Evaluate every rule of a claim mapping against the claims of an IdP response and collect the
 * union of granted global roles and project memberships. Pure: no DB, no side effects — the
 * caller decides how to apply the result (and whether to add-only or replace, per `unmatched`).
 */
export const evaluateClaimMapping = (mapping: ClaimMapping, claims: Record<string, unknown>): ClaimMappingResult => {
	const roles = new Set<string>()
	const membershipByKey = new Map<string, MappedMembership>()

	for (const rule of mapping.rules) {
		if (!ruleMatches(rule, claims[rule.claim])) {
			continue
		}
		for (const role of rule.grantRoles ?? []) {
			roles.add(role)
		}
		if (rule.grantMembership) {
			const membership = toMembership(rule.grantMembership)
			membershipByKey.set(`${membership.project}::${membership.role}`, membership)
		}
	}

	return {
		roles: [...roles],
		memberships: [...membershipByKey.values()],
	}
}

const toMembership = (membership: ClaimMappingMembership): MappedMembership => ({
	project: membership.project,
	role: membership.role,
	variables: (membership.variables ?? []).map(it => ({ name: it.name, values: [...it.values] })),
})

const ruleMatches = (rule: ClaimMappingRule, claimValue: unknown): boolean => {
	if (rule.equals !== undefined) {
		return matchEquals(claimValue, rule.equals)
	}
	if (rule.contains !== undefined) {
		return matchContains(claimValue, rule.contains)
	}
	// No condition: match on mere presence. Treat an explicit `false` boolean as "absent" so a
	// `groups`-style boolean flag only grants when truthy; everything else present-and-non-null matches.
	return claimValue !== undefined && claimValue !== null && claimValue !== false
}

const matchEquals = (claimValue: unknown, expected: string | number | boolean | null): boolean => {
	if (Array.isArray(claimValue)) {
		return claimValue.some(it => scalarEquals(it, expected))
	}
	return scalarEquals(claimValue, expected)
}

const matchContains = (claimValue: unknown, needle: string | number | boolean | null): boolean => {
	if (Array.isArray(claimValue)) {
		return claimValue.some(it => scalarEquals(it, needle))
	}
	if (typeof claimValue === 'string' && typeof needle === 'string') {
		return claimValue.includes(needle)
	}
	return scalarEquals(claimValue, needle)
}

const scalarEquals = (value: unknown, expected: string | number | boolean | null): boolean => {
	if (typeof value === 'string' || typeof value === 'number' || typeof value === 'boolean' || value === null) {
		return value === expected
	}
	return false
}
