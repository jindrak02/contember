import { SQL } from '../../../../src/tags.js'
import { ExpectedQuery } from '@contember/database-tester'

/** IdentityQuery — used by the claim-mapping snapshot to read an identity's global roles. */
export const selectIdentityRolesSql = (args: { identityId: string; roles: readonly string[] }): ExpectedQuery => ({
	sql: SQL`select "id", "description", "roles" from "tenant"."identity" where "id" in (?)`,
	parameters: [args.identityId],
	response: {
		rows: [{ id: args.identityId, description: null, roles: args.roles }],
	},
})
