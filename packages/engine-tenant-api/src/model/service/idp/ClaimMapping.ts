import * as Typesafe from '@contember/typesafe'
import { TenantRole } from '../../authorization/index.js'

/**
 * Provider-agnostic mapping of IdP claims/attributes to Contember global roles and project
 * memberships (A09). Stored on an IdP's `configuration.claimMapping`, so it rides inside the
 * existing `identity_provider.configuration` JSONB and needs no schema change — `addIDP` /
 * `updateIDP` already accept an opaque configuration object.
 *
 * Security boundary: a claim mapping is configured by whoever can call `addIDP`/`updateIDP`
 * (`project_admin`), but that role is explicitly forbidden from granting `super_admin` /
 * `project_creator` directly. To stop a claim mapping from laundering such an escalation, the
 * protected roles in {@link CLAIM_MAPPING_FORBIDDEN_ROLES} can never be granted — rejected at
 * config time and, defensively, filtered out again before any grant is applied on sign-in.
 *
 * Each rule inspects one `claim` from the IdP response (the raw claims flow through verbatim,
 * since `IDPResponse` is `& Record<string, unknown>`) and, when it matches, grants the listed
 * global roles and/or a project membership. Rules are independent and additive — every matching
 * rule contributes; a non-matching rule is simply skipped.
 *
 * Matching is declarative, never code:
 * - `equals`   — the claim equals the value (scalar compare; for array claims, the value is one
 *                of the elements).
 * - `contains` — the claim contains the value: substring for string claims, membership for array
 *                claims. This is the natural fit for multi-valued `groups`.
 * - neither    — the rule matches whenever the claim is merely present (and truthy for booleans).
 */
export const ClaimMappingMembership = Typesafe.intersection(
	Typesafe.object({
		project: Typesafe.string,
		role: Typesafe.string,
	}),
	Typesafe.partial({
		/** Membership variables to set, e.g. `[{ name: 'locale', values: ['cs'] }]`. */
		variables: Typesafe.array(Typesafe.object({
			name: Typesafe.string,
			values: Typesafe.array(Typesafe.string),
		})),
	}),
)

export type ClaimMappingMembership = ReturnType<typeof ClaimMappingMembership>

export const ClaimMappingRule = Typesafe.intersection(
	Typesafe.object({
		/** Name of the claim/attribute from the IdP response to inspect. */
		claim: Typesafe.string,
	}),
	Typesafe.partial({
		/** Match when the claim equals this value (array claims: when it contains this element). */
		equals: Typesafe.scalar,
		/** Match when the claim contains this value (substring for strings, element for arrays). */
		contains: Typesafe.scalar,
		/** Global roles to grant when the rule matches. Protected roles (see {@link CLAIM_MAPPING_FORBIDDEN_ROLES}) are rejected. */
		grantRoles: Typesafe.array(Typesafe.string),
		/** Project membership to grant when the rule matches. */
		grantMembership: ClaimMappingMembership,
	}),
)

export type ClaimMappingRule = ReturnType<typeof ClaimMappingRule>

export const ClaimMapping = Typesafe.intersection(
	Typesafe.object({
		rules: Typesafe.array(ClaimMappingRule),
	}),
	Typesafe.partial({
		/**
		 * When to apply the mapping:
		 * - `always` (default) — re-sync roles & memberships on every sign-in.
		 * - `sticky`           — apply only when the account is first created by auto-sign-up; existing
		 *                        accounts (including one being linked to this IdP for the first time) are
		 *                        left untouched.
		 */
		syncPolicy: Typesafe.enumeration('always', 'sticky'),
		/**
		 * How to treat existing grants the mapping does NOT (re)assign on this sign-in:
		 * - `keep`   (default, safer) — leave pre-existing roles/memberships untouched.
		 * - `remove` — strip roles/memberships that the mapping no longer grants (IdP becomes the
		 *              source of truth). Only ever touches grants the mapping itself could have made;
		 *              roles/memberships outside the mapping's vocabulary are never removed.
		 */
		unmatched: Typesafe.enumeration('keep', 'remove'),
	}),
)

export type ClaimMapping = ReturnType<typeof ClaimMapping>

export const DEFAULT_SYNC_POLICY: NonNullable<ClaimMapping['syncPolicy']> = 'always'
export const DEFAULT_UNMATCHED: NonNullable<ClaimMapping['unmatched']> = 'keep'

/**
 * Global roles a claim mapping may never grant — the same denylist that blocks a `project_admin`
 * (who holds `IDP_ADD`/`IDP_UPDATE`) from handing these out directly. Without it, an IdP configurer
 * could escalate to `super_admin` by routing the grant through a claim mapping fed by external
 * claims. Kept in sync with `PermissionsFactory`'s `forbiddenRoles`.
 */
export const CLAIM_MAPPING_FORBIDDEN_ROLES: ReadonlySet<string> = new Set([TenantRole.SUPER_ADMIN, TenantRole.PROJECT_CREATOR])

/** Distinct protected global roles a mapping's rules attempt to grant (empty when the mapping is safe). */
export const findForbiddenGrantRoles = (mapping: ClaimMapping): string[] => {
	const forbidden = new Set<string>()
	for (const rule of mapping.rules) {
		for (const role of rule.grantRoles ?? []) {
			if (CLAIM_MAPPING_FORBIDDEN_ROLES.has(role)) {
				forbidden.add(role)
			}
		}
	}
	return [...forbidden]
}

/**
 * Parse the optional `claimMapping` out of an IdP `configuration` blob. Returns `null` when no
 * mapping is configured (the common case — keeps the pre-A09 sign-in path untouched). Throws via
 * Typesafe when a mapping is present but malformed, so a misconfiguration surfaces loudly rather
 * than silently dropping grants.
 */
export const parseClaimMapping = (configuration: Record<string, unknown>): ClaimMapping | null => {
	const raw = configuration.claimMapping
	if (raw === undefined || raw === null) {
		return null
	}
	return ClaimMapping(raw, ['claimMapping'])
}
