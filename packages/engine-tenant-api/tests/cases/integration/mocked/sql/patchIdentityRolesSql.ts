import { SQL } from '../../../../src/tags.js'
import { ExpectedQuery } from '@contember/database-tester'

/** PatchIdentityGlobalRoles — add/remove global roles on an identity in one UPDATE. */
export const patchIdentityRolesSql = (args: {
	identityId: string
	add: readonly string[]
	remove: readonly string[]
}): ExpectedQuery => ({
	sql: SQL`UPDATE "tenant"."identity" SET "roles" = (
				SELECT JSONB_AGG(DISTINCT out_role)
				FROM JSONB_ARRAY_ELEMENTS_TEXT(roles || ?::jsonb) t(out_role)
				WHERE NOT(out_role = ANY (?::text[]))
			) WHERE "id" = ?`,
	parameters: [JSON.stringify(args.add), args.remove, args.identityId],
	response: { rowCount: 1 },
})
