use laravel::db::AnyTransaction;

/// `scanners`, unchanged from the Diesel migration of 2024-06-22: same columns,
/// same composite primary key. The Laravel app reads a table it did not invent,
/// so this migration is a no-op against a database that already has it.
pub async fn migrate(tx: &mut AnyTransaction<'_>) -> laravel::Result<()> {
    tx.schema()
        .create("scanners", |table| {
            table.string("ip");
            table
                .tiny_integer("ip_type")
                .unsigned()
                .comment("address family: 4 or 6");
            table.string("scanner_name");
            table.string("ip_ptr").nullable();
            table.timestamp("created_at");
            table.timestamp("updated_at").nullable();
            table.timestamp("last_seen_at").nullable();
            table.timestamp("last_checked_at").nullable();

            table.primary(["ip", "ip_type"]);
        })
        .await
}
