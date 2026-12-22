# Export orders as CSV

Support staff need to download orders for spreadsheets.

- Columns, in this order: `id,customer,total,currency,created_at,status`.
- `total` is a decimal with two places (`1234` cents -> `12.34`).
- `created_at` is ISO 8601 in UTC (`2026-03-01T09:30:00Z`).
- Fields containing a comma, quote or newline are quoted per RFC 4180; quotes are doubled.
- Customer names that start with `=`, `+`, `-` or `@` are prefixed with a single quote to stop spreadsheet formula injection.
- The export respects the same status filter as the dashboard (`filterOrders`).
- Output uses `\r\n` line endings and starts with a UTF-8 BOM so Excel reads accents correctly.
- No new dependencies.
