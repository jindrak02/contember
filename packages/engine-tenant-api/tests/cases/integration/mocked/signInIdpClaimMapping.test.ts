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
				// before snapshot
				selectIdentityRolesSql({ identityId, roles: [] }),
				// apply roles
				patchIdentityRolesSql({ identityId, add: ['super_admin'], remove: [] }),
				// after snapshot
				selectIdentityRolesSql({ identityId, roles: ['super_admin'] }),
				getConfigSql(),
				getIdentityByIdSql({ identityId, roles: ['super_admin'] }),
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
					after: { roles: ['super_admin'], memberships: [] },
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
