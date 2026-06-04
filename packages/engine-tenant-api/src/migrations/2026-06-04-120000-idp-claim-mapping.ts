import { MigrationBuilder } from '@contember/database-migrations'

// A09 — IdP claim mapping. The mapping itself rides inside the existing
// `identity_provider.configuration` JSONB (`configuration.claimMapping`), so no table or column
// change is needed. This migration only wires the call site: the new `idp_role_mapped` audit
// action emitted by the IDP sign-in resolver when claim-mapping (re)syncs roles/memberships.
const sql = `
ALTER TYPE "auth_log_type" ADD VALUE IF NOT EXISTS 'idp_role_mapped';
`

export default async function(builder: MigrationBuilder) {
	builder.sql(sql)
}
