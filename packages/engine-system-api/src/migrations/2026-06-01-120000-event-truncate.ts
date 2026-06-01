import { MigrationBuilder } from '@contember/database-migrations'

const sql = `
ALTER DOMAIN "event_data_type" DROP CONSTRAINT "event_data_type_check";
ALTER DOMAIN "event_data_type"
	ADD CONSTRAINT "event_data_type_check" CHECK ((VALUE = ANY (ARRAY['create'::"text", 'update'::"text", 'delete'::"text", 'truncate'::"text"])));
ALTER TABLE "event_data" ALTER COLUMN "table_name" DROP NOT NULL;
ALTER TABLE "event_data" ALTER COLUMN "row_ids" DROP NOT NULL;
`

export default async function(builder: MigrationBuilder) {
	builder.sql(sql)
}
