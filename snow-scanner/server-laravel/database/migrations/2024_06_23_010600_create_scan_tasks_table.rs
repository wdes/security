use laravel::db::AnyTransaction;

/// `scan_tasks`, unchanged from the Diesel migration of 2024-06-23.
pub async fn migrate(tx: &mut AnyTransaction<'_>) -> laravel::Result<()> {
    tx.schema()
        .create("scan_tasks", |table| {
            table.string("task_group_id");
            table.string("cidr");
            table.string("created_by_username");
            table.timestamp("created_at");
            table.timestamp("updated_at").nullable();
            table.timestamp("started_at").nullable();
            table.timestamp("still_processing_at").nullable();
            table.timestamp("ended_at").nullable();

            table.primary(["task_group_id", "cidr"]);
        })
        .await
}
