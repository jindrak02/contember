import { DatabaseContext } from '../../utils/index.js'
import { IdentityProviderRow } from '../../queries/idp/types.js'
import { IDPResponse } from './IdentityProviderHandler.js'
import { CLAIM_MAPPING_FORBIDDEN_ROLES, ClaimMapping, DEFAULT_SYNC_POLICY, DEFAULT_UNMATCHED, parseClaimMapping } from './ClaimMapping.js'
import { evaluateClaimMapping, MappedMembership } from './ClaimMappingEvaluator.js'
import { IdentityQuery, ProjectBySlugQuery, ProjectMembershipByIdentityQuery } from '../../queries/index.js'
import { CreateOrUpdateProjectMembershipCommand, PatchIdentityGlobalRoles, RemoveProjectMembershipCommand } from '../../commands/index.js'

export type ClaimMappingSnapshot = {
	readonly roles: readonly string[]
	readonly memberships: readonly { readonly project: string; readonly role: string }[]
}

export type ClaimMappingAudit = {
	readonly before: ClaimMappingSnapshot
	readonly after: ClaimMappingSnapshot
	readonly syncPolicy: NonNullable<ClaimMapping['syncPolicy']>
	readonly unmatched: NonNullable<ClaimMapping['unmatched']>
}

/**
 * Applies an IdP's `claimMapping` (A09) after a person has been resolved on sign-in: evaluates the
 * declarative rules against the IdP claims and grants the resulting global roles and project
 * memberships, honouring the per-IdP `syncPolicy` (`always` vs `sticky`) and `unmatched`
 * (`keep` vs `remove`) settings.
 *
 * Runs inside the sign-in transaction. Returns a `{ before, after }` audit delta (or `null` when
 * nothing changed / no mapping is configured) so the resolver can emit the `idp_role_mapped`
 * audit entry — audit lives at the resolver layer, never here.
 */
export class IDPClaimSyncService {
	async sync(
		db: DatabaseContext,
		provider: IdentityProviderRow,
		claim: IDPResponse,
		identity: { id: string },
		isNewPerson: boolean,
	): Promise<ClaimMappingAudit | null> {
		const mapping = parseClaimMapping(provider.configuration)
		if (!mapping || mapping.rules.length === 0) {
			return null
		}

		const syncPolicy = mapping.syncPolicy ?? DEFAULT_SYNC_POLICY
		const unmatched = mapping.unmatched ?? DEFAULT_UNMATCHED

		// `sticky`: only apply at account creation; an existing account keeps whatever it has.
		if (syncPolicy === 'sticky' && !isNewPerson) {
			return null
		}

		const result = evaluateClaimMapping(mapping, claim)

		// Defence in depth: a claim mapping must never grant a protected global role (`super_admin`,
		// `project_creator`). `addIDP`/`updateIDP` already reject such a mapping at config time; this
		// filter guarantees the invariant holds even for configs written before that validation
		// existed (or out-of-band), and keeps those roles out of the removal vocabulary below.
		const grantedRoles = result.roles.filter(role => !CLAIM_MAPPING_FORBIDDEN_ROLES.has(role))

		// The mapping's "vocabulary": every role / (project, role) any rule could grant. Removal is
		// strictly bounded to this set so roles or memberships managed outside the mapping are never
		// stripped, even under `unmatched: 'remove'`.
		const vocabularyRoles = new Set<string>()
		const vocabularyMembershipSlugs = new Set<string>()
		for (const rule of mapping.rules) {
			for (const role of rule.grantRoles ?? []) {
				if (!CLAIM_MAPPING_FORBIDDEN_ROLES.has(role)) {
					vocabularyRoles.add(role)
				}
			}
			if (rule.grantMembership) {
				vocabularyMembershipSlugs.add(rule.grantMembership.project)
			}
		}

		const before = await this.snapshot(db, identity.id, vocabularyMembershipSlugs)

		await this.applyRoles(db, identity.id, before.roles, grantedRoles, vocabularyRoles, unmatched)
		await this.applyMemberships(db, identity.id, result.memberships, unmatched)

		const after = await this.snapshot(db, identity.id, vocabularyMembershipSlugs)

		if (snapshotEquals(before, after)) {
			return null
		}

		return { before, after, syncPolicy, unmatched }
	}

	private async applyRoles(
		db: DatabaseContext,
		identityId: string,
		currentRoles: readonly string[],
		grantedRoles: readonly string[],
		vocabularyRoles: ReadonlySet<string>,
		unmatched: NonNullable<ClaimMapping['unmatched']>,
	): Promise<void> {
		const granted = new Set(grantedRoles)
		const add = grantedRoles.filter(role => !currentRoles.includes(role))
		const remove = unmatched === 'remove'
			? currentRoles.filter(role => vocabularyRoles.has(role) && !granted.has(role))
			: []
		if (add.length === 0 && remove.length === 0) {
			return
		}
		await db.commandBus.execute(new PatchIdentityGlobalRoles(identityId, add, remove))
	}

	private async applyMemberships(
		db: DatabaseContext,
		identityId: string,
		grantedMemberships: readonly MappedMembership[],
		unmatched: NonNullable<ClaimMapping['unmatched']>,
	): Promise<void> {
		// Group granted memberships by project so each project is resolved (slug -> id) only once.
		const byProject = new Map<string, MappedMembership[]>()
		for (const membership of grantedMemberships) {
			const list = byProject.get(membership.project) ?? []
			list.push(membership)
			byProject.set(membership.project, list)
		}

		for (const [projectSlug, memberships] of byProject) {
			const project = await db.queryHandler.fetch(new ProjectBySlugQuery(projectSlug))
			if (!project) {
				// Mapping references a project that does not exist (or was deleted) — skip it rather
				// than fail the whole sign-in. The audit's before/after won't reflect it.
				continue
			}

			const grantedRoles = new Set(memberships.map(it => it.role))

			if (unmatched === 'remove') {
				const existing = await db.queryHandler.fetch(new ProjectMembershipByIdentityQuery({ id: project.id }, [identityId]))
				for (const membership of existing) {
					if (!grantedRoles.has(membership.role)) {
						await db.commandBus.execute(new RemoveProjectMembershipCommand(project.id, identityId, membership.role))
					}
				}
			}

			for (const membership of memberships) {
				await db.commandBus.execute(
					new CreateOrUpdateProjectMembershipCommand(project.id, identityId, {
						role: membership.role,
						// Drop variables with no values: an empty `set` makes CreateOrUpdate delete the very
						// membership it just created (its empty-variable → soft-delete branch), silently
						// revoking the grant. A variable with no values simply isn't applied.
						variables: membership.variables
							.filter(it => it.values.length > 0)
							.map(it => ({ name: it.name, set: [...it.values] })),
					}),
				)
			}
		}
	}

	/**
	 * Snapshot the identity's mapping-relevant grants for the audit delta: its global roles, plus
	 * its memberships in every project the mapping references (resolved by slug).
	 */
	private async snapshot(
		db: DatabaseContext,
		identityId: string,
		projectSlugs: ReadonlySet<string>,
	): Promise<ClaimMappingSnapshot> {
		const [identity] = await db.queryHandler.fetch(new IdentityQuery([identityId]))
		const roles = identity?.roles ?? []

		const memberships: { project: string; role: string }[] = []
		for (const slug of projectSlugs) {
			const project = await db.queryHandler.fetch(new ProjectBySlugQuery(slug))
			if (!project) {
				continue
			}
			const rows = await db.queryHandler.fetch(new ProjectMembershipByIdentityQuery({ id: project.id }, [identityId]))
			for (const row of rows) {
				memberships.push({ project: slug, role: row.role })
			}
		}

		return { roles: [...roles].sort(), memberships: sortMemberships(memberships) }
	}
}

const sortMemberships = (
	memberships: readonly { project: string; role: string }[],
): readonly { project: string; role: string }[] => [...memberships].sort((a, b) => a.project.localeCompare(b.project) || a.role.localeCompare(b.role))

const snapshotEquals = (a: ClaimMappingSnapshot, b: ClaimMappingSnapshot): boolean => JSON.stringify(a) === JSON.stringify(b)
