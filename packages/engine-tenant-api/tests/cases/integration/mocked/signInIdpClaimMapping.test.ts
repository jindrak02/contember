import { executeTenantTest } from '../../../src/testTenant.js'
import { testUuid } from '../../../src/testUuid.js'
import { expect, test } from 'bun:test'
import { signInIDP } from './gql/signInIdp.js'
import { sqlTransaction } from './sql/sqlTransaction.js'
import { getIdpBySlugSql } from './sql/getIdpBySlugSql.js'
import { getPersonByIdpSql } from './sql/getPersonByIdpSql.js'
import { createSessionKeySql } from './sql/createSessionKeySql.js'
import { getIdentityProjectsSql } from './sql/getIdentityProjectsSql.js'
import { selectMembershipsSql } from './sql/selectMembershipsSql.js'
import { getConfigSql } from './sql/getConfigSql.js'
import { getIdentityByIdSql } from './sql/getIdentityByIdSql.js'
import { getAuthPoliciesSql } from './sql/authPolicySql.js'
import { patchIdentityRolesSql } from './sql/patchIdentityRolesSql.js'
import { selectIdentityRolesSql } from './sql/selectIdentityRolesSql.js'
import { getProjectBySlugSql } from './sql/getProjectBySlugSql.js'
import { createMembershipSql } from './sql/createMembershipSql.js'
import { removeMembershipSql } from './sql/removeMembershipSql.js'

const baseSignInQuery = signInIDP({
	identityProvider: 'mock',
	idpResponse: { url: 'test' },
	redirectUrl: 'test',
	sessionData: {},
})

test('claim mapping grants a global role on sign-in (always sync, existing person)', async () => {
	const externalIdentifier = 'abcd'
	const email = 'john@doe.com'
	const identityId = testUuid(2)
	const personId = testUuid(7)
	const projectId = testUuid(10)
	const apiKeyId = testUuid(1)
	const idpId = testUuid(20)
	await executeTenantTest({
		query: baseSignInQuery,
		executes: [
			...sqlTransaction(
				getIdpBySlugSql({
					slug: 'mock',
					response: {
						id: idpId,
						autoSignUp: false,
						exclusive: false,
						initReturnsConfig: false,
						requireVerifiedEmail: false,
						configuration: {
							externalIdentifier,
							email,
							claims: { groups: ['IT-Admins', 'All-Staff'] },
							claimMapping: {
								rules: [
									{ claim: 'groups', contains: 'IT-Admins', grantRoles: ['reviewer'] },
								],
							},
						},
						disabledAt: null,
						slug: 'mock',
						type: 'mock',
					},
				}),
				getPersonByIdpSql({
					externalIdentifier,
					identityProviderId: idpId,
					response: { email, password: '123', identityId, personId, roles: [] },
				}),
				// before snapshot
				selectIdentityRolesSql({ identityId, roles: [] }),
				// apply roles
				patchIdentityRolesSql({ identityId, add: ['reviewer'], remove: [] }),
				// after snapshot
				selectIdentityRolesSql({ identityId, roles: ['reviewer'] }),
				getConfigSql(),
				getIdentityByIdSql({ identityId, roles: ['reviewer'] }),
				getAuthPoliciesSql(),
				createSessionKeySql({ apiKeyId, identityId }),
			),
			getIdentityProjectsSql({ identityId, projectId }),
			selectMembershipsSql({
				identityId,
				projectId,
				membershipsResponse: [{ role: 'editor', variables: [{ name: 'locale', values: ['cs'] }] }],
			}),
		],
		return: {
			data: {
				signInIDP: {
					ok: true,
					errors: [],
					result: { token: '0000000000000000000000000000000000000000' },
				},
			},
		},
		expectedAuthLog: [
			{ type: 'idp_login', response: expect.objectContaining({ ok: true }) },
			{
				type: 'idp_role_mapped',
				response: expect.objectContaining({ ok: true }),
				personId,
				identityProviderId: idpId,
				eventData: {
					before: { roles: [], memberships: [] },
					after: { roles: ['reviewer'], memberships: [] },
					syncPolicy: 'always',
					unmatched: 'keep',
				},
			},
		],
	})
})

test('claim mapping grants a project membership on sign-in', async () => {
	const externalIdentifier = 'abcd'
	const email = 'john@doe.com'
	const identityId = testUuid(2)
	const personId = testUuid(7)
	const idpId = testUuid(20)
	const mappedProjectId = testUuid(30)
	const sessionProjectId = testUuid(10)
	// uuid() is a global incrementing generator: the membership insert consumes #1, the session key #2.
	const membershipId = testUuid(1)
	const apiKeyId = testUuid(2)
	await executeTenantTest({
		query: baseSignInQuery,
		executes: [
			...sqlTransaction(
				getIdpBySlugSql({
					slug: 'mock',
					response: {
						id: idpId,
						autoSignUp: false,
						exclusive: false,
						initReturnsConfig: false,
						requireVerifiedEmail: false,
						configuration: {
							externalIdentifier,
							email,
							claims: { department: 'Editorial' },
							claimMapping: {
								rules: [
									{ claim: 'department', equals: 'Editorial', grantMembership: { project: 'demo', role: 'editor' } },
								],
							},
						},
						disabledAt: null,
						slug: 'mock',
						type: 'mock',
					},
				}),
				getPersonByIdpSql({
					externalIdentifier,
					identityProviderId: idpId,
					response: { email, password: '123', identityId, personId, roles: [] },
				}),
				// before snapshot: roles + memberships of the mapped project
				selectIdentityRolesSql({ identityId, roles: [] }),
				getProjectBySlugSql({ projectSlug: 'demo', response: { id: mappedProjectId, name: 'demo', slug: 'demo', config: {} } as any }),
				selectMembershipsSql({ identityId, projectId: mappedProjectId, membershipsResponse: [] }),
				// apply memberships: resolve project, insert membership
				getProjectBySlugSql({ projectSlug: 'demo', response: { id: mappedProjectId, name: 'demo', slug: 'demo', config: {} } as any }),
				createMembershipSql({ membershipId, identityId, projectId: mappedProjectId, role: 'editor' }),
				// after snapshot
				selectIdentityRolesSql({ identityId, roles: [] }),
				getProjectBySlugSql({ projectSlug: 'demo', response: { id: mappedProjectId, name: 'demo', slug: 'demo', config: {} } as any }),
				selectMembershipsSql({ identityId, projectId: mappedProjectId, membershipsResponse: [{ role: 'editor', variables: [] }] }),
				getConfigSql(),
				getIdentityByIdSql({ identityId }),
				getAuthPoliciesSql(),
				createSessionKeySql({ apiKeyId, identityId }),
			),
			getIdentityProjectsSql({ identityId, projectId: sessionProjectId }),
			selectMembershipsSql({
				identityId,
				projectId: sessionProjectId,
				membershipsResponse: [{ role: 'editor', variables: [{ name: 'locale', values: ['cs'] }] }],
			}),
		],
		return: {
			data: {
				signInIDP: {
					ok: true,
					errors: [],
					result: { token: '0000000000000000000000000000000000000000' },
				},
			},
		},
		expectedAuthLog: [
			{ type: 'idp_login', response: expect.objectContaining({ ok: true }) },
			{
				type: 'idp_role_mapped',
				response: expect.objectContaining({ ok: true }),
				personId,
				identityProviderId: idpId,
				eventData: {
					before: { roles: [], memberships: [] },
					after: { roles: [], memberships: [{ project: 'demo', role: 'editor' }] },
					syncPolicy: 'always',
					unmatched: 'keep',
				},
			},
		],
	})
})

test('sticky sync policy skips re-mapping for an existing person (no role change, no audit)', async () => {
	const externalIdentifier = 'abcd'
	const email = 'john@doe.com'
	const identityId = testUuid(2)
	const personId = testUuid(7)
	const projectId = testUuid(10)
	const apiKeyId = testUuid(1)
	const idpId = testUuid(20)
	await executeTenantTest({
		query: baseSignInQuery,
		executes: [
			...sqlTransaction(
				getIdpBySlugSql({
					slug: 'mock',
					response: {
						id: idpId,
						autoSignUp: false,
						exclusive: false,
						initReturnsConfig: false,
						requireVerifiedEmail: false,
						configuration: {
							externalIdentifier,
							email,
							claims: { groups: ['IT-Admins'] },
							claimMapping: {
								syncPolicy: 'sticky',
								rules: [
									{ claim: 'groups', contains: 'IT-Admins', grantRoles: ['reviewer'] },
								],
							},
						},
						disabledAt: null,
						slug: 'mock',
						type: 'mock',
					},
				}),
				getPersonByIdpSql({
					externalIdentifier,
					identityProviderId: idpId,
					response: { email, password: '123', identityId, personId, roles: [] },
				}),
				// sticky + existing person → mapping is skipped entirely, no snapshot / patch queries
				getConfigSql(),
				getIdentityByIdSql({ identityId }),
				getAuthPoliciesSql(),
				createSessionKeySql({ apiKeyId, identityId }),
			),
			getIdentityProjectsSql({ identityId, projectId }),
			selectMembershipsSql({
				identityId,
				projectId,
				membershipsResponse: [{ role: 'editor', variables: [{ name: 'locale', values: ['cs'] }] }],
			}),
		],
		return: {
			data: {
				signInIDP: {
					ok: true,
					errors: [],
					result: { token: '0000000000000000000000000000000000000000' },
				},
			},
		},
		// Only the login is audited — no idp_role_mapped because nothing was synced.
		expectedAuthLog: { type: 'idp_login', response: expect.objectContaining({ ok: true }) },
	})
})

test('claim mapping can never grant a protected global role (super_admin is filtered out)', async () => {
	const externalIdentifier = 'abcd'
	const email = 'john@doe.com'
	const identityId = testUuid(2)
	const personId = testUuid(7)
	const projectId = testUuid(10)
	const apiKeyId = testUuid(1)
	const idpId = testUuid(20)
	await executeTenantTest({
		query: baseSignInQuery,
		executes: [
			...sqlTransaction(
				getIdpBySlugSql({
					slug: 'mock',
					response: {
						id: idpId,
						autoSignUp: false,
						exclusive: false,
						initReturnsConfig: false,
						requireVerifiedEmail: false,
						configuration: {
							externalIdentifier,
							email,
							claims: { groups: ['IT-Admins'] },
							// A maliciously/mistakenly configured mapping that tries to grant super_admin.
							claimMapping: {
								rules: [
									{ claim: 'groups', contains: 'IT-Admins', grantRoles: ['super_admin'] },
								],
							},
						},
						disabledAt: null,
						slug: 'mock',
						type: 'mock',
					},
				}),
				getPersonByIdpSql({
					externalIdentifier,
					identityProviderId: idpId,
					response: { email, password: '123', identityId, personId, roles: [] },
				}),
				// super_admin is dropped before any grant → before/after snapshots are identical, no patch.
				selectIdentityRolesSql({ identityId, roles: [] }),
				selectIdentityRolesSql({ identityId, roles: [] }),
				getConfigSql(),
				getIdentityByIdSql({ identityId }),
				getAuthPoliciesSql(),
				createSessionKeySql({ apiKeyId, identityId }),
			),
			getIdentityProjectsSql({ identityId, projectId }),
			selectMembershipsSql({
				identityId,
				projectId,
				membershipsResponse: [{ role: 'editor', variables: [{ name: 'locale', values: ['cs'] }] }],
			}),
		],
		return: {
			data: {
				signInIDP: {
					ok: true,
					errors: [],
					result: { token: '0000000000000000000000000000000000000000' },
				},
			},
		},
		// Nothing was granted, so only the login is audited — no idp_role_mapped.
		expectedAuthLog: { type: 'idp_login', response: expect.objectContaining({ ok: true }) },
	})
})

test('unmatched: remove strips a stale vocabulary role and grants the matched one', async () => {
	const externalIdentifier = 'abcd'
	const email = 'john@doe.com'
	const identityId = testUuid(2)
	const personId = testUuid(7)
	const projectId = testUuid(10)
	const apiKeyId = testUuid(1)
	const idpId = testUuid(20)
	await executeTenantTest({
		query: baseSignInQuery,
		executes: [
			...sqlTransaction(
				getIdpBySlugSql({
					slug: 'mock',
					response: {
						id: idpId,
						autoSignUp: false,
						exclusive: false,
						initReturnsConfig: false,
						requireVerifiedEmail: false,
						configuration: {
							externalIdentifier,
							email,
							claims: { groups: ['Editors'] },
							claimMapping: {
								unmatched: 'remove',
								rules: [
									{ claim: 'groups', contains: 'Editors', grantRoles: ['editor'] },
									// `admin` is in the mapping vocabulary but not granted this sign-in.
									{ claim: 'groups', contains: 'Admins', grantRoles: ['admin'] },
								],
							},
						},
						disabledAt: null,
						slug: 'mock',
						type: 'mock',
					},
				}),
				getPersonByIdpSql({
					externalIdentifier,
					identityProviderId: idpId,
					response: { email, password: '123', identityId, personId, roles: [] },
				}),
				// before snapshot: identity currently holds the stale vocabulary role `admin`.
				selectIdentityRolesSql({ identityId, roles: ['admin'] }),
				// grant `editor`, remove the stale (in-vocabulary, no longer matched) `admin`.
				patchIdentityRolesSql({ identityId, add: ['editor'], remove: ['admin'] }),
				// after snapshot
				selectIdentityRolesSql({ identityId, roles: ['editor'] }),
				getConfigSql(),
				getIdentityByIdSql({ identityId, roles: ['editor'] }),
				getAuthPoliciesSql(),
				createSessionKeySql({ apiKeyId, identityId }),
			),
			getIdentityProjectsSql({ identityId, projectId }),
			selectMembershipsSql({
				identityId,
				projectId,
				membershipsResponse: [{ role: 'editor', variables: [{ name: 'locale', values: ['cs'] }] }],
			}),
		],
		return: {
			data: {
				signInIDP: {
					ok: true,
					errors: [],
					result: { token: '0000000000000000000000000000000000000000' },
				},
			},
		},
		expectedAuthLog: [
			{ type: 'idp_login', response: expect.objectContaining({ ok: true }) },
			{
				type: 'idp_role_mapped',
				response: expect.objectContaining({ ok: true }),
				personId,
				identityProviderId: idpId,
				eventData: {
					before: { roles: ['admin'], memberships: [] },
					after: { roles: ['editor'], memberships: [] },
					syncPolicy: 'always',
					unmatched: 'remove',
				},
			},
		],
	})
})

test('unmatched: remove strips a no-longer-granted membership in a mapped project', async () => {
	const externalIdentifier = 'abcd'
	const email = 'john@doe.com'
	const identityId = testUuid(2)
	const personId = testUuid(7)
	const idpId = testUuid(20)
	const mappedProjectId = testUuid(30)
	const sessionProjectId = testUuid(10)
	// uuid() is a global incrementing generator: the membership insert consumes #1, the session key #2.
	const membershipId = testUuid(1)
	const apiKeyId = testUuid(2)
	const mappedProject = { id: mappedProjectId, name: 'demo', slug: 'demo', config: {} } as any
	await executeTenantTest({
		query: baseSignInQuery,
		executes: [
			...sqlTransaction(
				getIdpBySlugSql({
					slug: 'mock',
					response: {
						id: idpId,
						autoSignUp: false,
						exclusive: false,
						initReturnsConfig: false,
						requireVerifiedEmail: false,
						configuration: {
							externalIdentifier,
							email,
							claims: { department: 'Editorial' },
							claimMapping: {
								unmatched: 'remove',
								rules: [
									{ claim: 'department', equals: 'Editorial', grantMembership: { project: 'demo', role: 'editor' } },
								],
							},
						},
						disabledAt: null,
						slug: 'mock',
						type: 'mock',
					},
				}),
				getPersonByIdpSql({
					externalIdentifier,
					identityProviderId: idpId,
					response: { email, password: '123', identityId, personId, roles: [] },
				}),
				// before snapshot: identity holds `editor` (still granted) and a stale `reviewer`.
				selectIdentityRolesSql({ identityId, roles: [] }),
				getProjectBySlugSql({ projectSlug: 'demo', response: mappedProject }),
				selectMembershipsSql({
					identityId,
					projectId: mappedProjectId,
					membershipsResponse: [{ role: 'editor', variables: [] }, { role: 'reviewer', variables: [] }],
				}),
				// apply memberships: resolve project, drop the no-longer-granted `reviewer`, (re)create `editor`.
				getProjectBySlugSql({ projectSlug: 'demo', response: mappedProject }),
				selectMembershipsSql({
					identityId,
					projectId: mappedProjectId,
					membershipsResponse: [{ role: 'editor', variables: [] }, { role: 'reviewer', variables: [] }],
				}),
				removeMembershipSql({ projectId: mappedProjectId, identityId, role: 'reviewer' }),
				createMembershipSql({ membershipId, identityId, projectId: mappedProjectId, role: 'editor' }),
				// after snapshot: only `editor` remains.
				selectIdentityRolesSql({ identityId, roles: [] }),
				getProjectBySlugSql({ projectSlug: 'demo', response: mappedProject }),
				selectMembershipsSql({ identityId, projectId: mappedProjectId, membershipsResponse: [{ role: 'editor', variables: [] }] }),
				getConfigSql(),
				getIdentityByIdSql({ identityId }),
				getAuthPoliciesSql(),
				createSessionKeySql({ apiKeyId, identityId }),
			),
			getIdentityProjectsSql({ identityId, projectId: sessionProjectId }),
			selectMembershipsSql({
				identityId,
				projectId: sessionProjectId,
				membershipsResponse: [{ role: 'editor', variables: [{ name: 'locale', values: ['cs'] }] }],
			}),
		],
		return: {
			data: {
				signInIDP: {
					ok: true,
					errors: [],
					result: { token: '0000000000000000000000000000000000000000' },
				},
			},
		},
		expectedAuthLog: [
			{ type: 'idp_login', response: expect.objectContaining({ ok: true }) },
			{
				type: 'idp_role_mapped',
				response: expect.objectContaining({ ok: true }),
				personId,
				identityProviderId: idpId,
				eventData: {
					before: { roles: [], memberships: [{ project: 'demo', role: 'editor' }, { project: 'demo', role: 'reviewer' }] },
					after: { roles: [], memberships: [{ project: 'demo', role: 'editor' }] },
					syncPolicy: 'always',
					unmatched: 'remove',
				},
			},
		],
	})
})
