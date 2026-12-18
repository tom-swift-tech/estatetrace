# Network exposure results

The Network Exposure page reads findings from the local `network_exposure_findings` table. Large
tenant scans are not rendered in one response:

- The API defaults to 100 findings per page and accepts at most 200.
- Outcome, verdict, subscription, resource type, and text-search filters are applied in SQLite.
- Global pass, fail, and verdict totals remain independent of the current filters and page.
- Each finding includes its subscription display name. The UI shows that name rather than the Azure
  subscription ID and can search by it.
- JSON export walks every matching page, so exporting remains complete even when the table has tens
  of thousands of findings.

`/api/network/exposure` accepts `page`, `page_size`, `outcome`, `verdict`, `subscription_id`,
`resource_type`, and `search`. Pages are zero-based. Search matches resource name, subscription
display name, resource type, subscription ID, and serialized finding details. Search is limited to
128 characters after trimming.

The `010_network_exposure_query_indexes.sql` migration adds the ordering index used by the common
outcome-and-name page query. Do not renumber shipped migrations.

For tenant-wide Azure Resource Graph collection, the network collector uses batches of 100
resources. This keeps the projected network-resource response below the service response limit
while preserving complete collection across all continuation pages.
