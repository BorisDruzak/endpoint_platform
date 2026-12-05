# Workstation diagnostics provider deployment

On 2026-12-05 at 20:17 +05:00, production switched to Endpoint Platform
`53c2cd6199eed421ec6755fdb98a8e21c13e1859`. The provider archive matched the
staging archive at SHA-256
`808a4b19c18c6728bc8c44bc90430cef14103ea6fb924f767317ae045e1b6df3`.
The previous provider `1cc8415393579f28d429ca38ec70776f7e01a358` remains
available through the production rollback marker.

Both jobs in the [provider release gate](https://github.com/BorisDruzak/endpoint_platform/actions/runs/47534180312)
passed at the deployed revision. The PostgreSQL suite passed 127 focused tests
and verified the migrations from `0060_peripheral_summary_steps` through
`0063_collection_elapsed`.

The production PostgreSQL backup passed the archive inventory check. Its SHA-256
is `0aff00ce91272c592998c5231a9bae23110b17b6711d09a39a78f80bdeedb0ba`.
After restart, the API and worker were active, HTTPS passed with the internal CA,
the Console served the expected asset, and the gateway accepted 22 fresh device
sessions. The authenticated Helpdesk catalog continued to return the existing
HTTPS and peripheral checks.

The new workstation capabilities remain disabled in production configuration.
Helpdesk acceptance and the Core releases follow their own release gates.
