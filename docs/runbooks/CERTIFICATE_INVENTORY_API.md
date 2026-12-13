# Certificate inventory service access

Collection policy (`certificate_policies`) and read access (`certificate_grants`)
are independent. Keep both disabled until the
pilot device UUIDs and the consumer have been approved. A reader can see
retained complete snapshots on its granted devices even when collection stops.
The first release suppresses both display names. An observed certificate proves
neither ownership nor revocation.

## Collection policy

The 0066 migration starts with an empty allowlist. Approve a group by its exact
device UUIDs. In a reviewed Endpoint administration transaction bind each UUID,
the JSON list of stores and the interval in hours (default 24, range 1–168).
The agent and the service client have no access to this transaction.

```sql
INSERT INTO certificate_policies (device_id, enabled, stores, interval_hours)
VALUES (:device_id, TRUE, CAST(:stores AS json), :hours)
ON CONFLICT (device_id) DO UPDATE SET enabled = TRUE, stores = EXCLUDED.stores,
    interval_hours = EXCLUDED.interval_hours;
```

Allowed stores are `windows_machine_my`, `windows_user_my` and `alt_user_my`.
Only the matching platform receives jobs. The agent checks the switch on
connection and within five minutes while disabled. Once enabled it discovers
sessions every minute. A new device has a deterministic delay under 30 minutes.
A new user of a known store can be scanned immediately. No HTTP-only connection
can request a scan. A missing companion yields an unavailable observation.
User identifiers are derived locally. Losing the local salt starts a new
user reference. Treat absent users as unknown until observed again.

To stop, set `enabled = FALSE` for the approved devices. This prevents new
assignments and rejects in-flight deliveries. Local workers already running
may finish their bounded read. No full snapshot is deleted by the switch.
Allow a day for abandoned multipart uploads to expire. Previous complete
snapshots remain readable for at least 48 hours after replacement. Expired
references are retained for 30 days from creation or until superseded and
eligible for cleanup. A 404 or 410 requires refreshing the scope list.

For rollback pause both automatic rollout policies, disable certificate
collection, and revert application and worker together while preserving the
additive tables. Downgrading 0066 removes the inventory. Test database restore
separately before any destructive downgrade. Keep the protected local
`certificate-outbox` outside diagnostics and operator exports.

## Provision a dedicated reader

1. Apply the server migration for `certificate_grants` and the inventory tables.
   In the Endpoint administration environment, create a dedicated `ServiceClient`
   for this source. Record its UUID and the approved Endpoint device UUIDs.
2. Use `endpoint_server.auth.service_tokens.create_service_credential` in the
   server's credential provisioning workflow with that UUID, a future expiry,
   the operator and request ID, and `scopes=["certificates.read"]`. Deliver the
   one-time token directly to the synchronizer's private secret store. Keep the
   service pepper on Endpoint. Never print tokens or put them in command arguments.
3. Before granting access, verify that the scopes request returns an empty page.
   Add one grant per approved device through a reviewed server-side transaction.
   The following SQL uses bound parameters. Record the change request, reviewer,
   client UUID and device UUID in the operations log. The consumer has no database
   credentials.

```sql
INSERT INTO certificate_grants (service_client_id, device_id)
VALUES (:service_client_id, :device_id)
ON CONFLICT DO NOTHING
RETURNING service_client_id, device_id;
```

4. Verify the granted UUIDs in the summary and confirm that a known snapshot
   outside the grant returns HTTP 404. Any credential with `certificates.read`
   on this same client shares these grants. Use distinct clients for different
   device sets. `devices.read` lists the fleet independently and requires a
   separate access review. Neither context permissions nor device listing
   permits certificate reads.

## Read and validate

The synchronizer should use a DNS HTTPS origin and the trusted CA file.
`GET /healthz` checks availability. A successful authenticated request to
`GET /api/v1/certificate-inventory/scopes` checks service access. Fetch each
changed complete snapshot at
`GET /api/v1/certificate-inventory/snapshots/{snapshot_id}/entries`. Both
routes default to 100 records per page and accept 1 through 250. Pass the
opaque `next_cursor` back as `cursor` on the same route with the same client
and limit. A null cursor ends the sequence. Use the SDK to follow pages.

```python
from endpoint_platform_client import EndpointPlatformClient

with EndpointPlatformClient(origin, token_file=token_file, ca_file=ca_file) as api:
    for scope in api.list_certificate_scopes():
        snapshot = scope.last_complete
        if snapshot is None or already_imported(snapshot.snapshot_id):
            continue
        rows = list(api.iter_certificate_entries(snapshot.snapshot_id))
        if len(rows) != snapshot.entry_count:
            raise ValueError("Incomplete certificate snapshot")
        apply_atomically(scope, snapshot, rows)
```

The example leaves connection settings, deduplication and the import transaction
to the consumer. Key imported facts by source and device/scope UUID. Keep
the previous complete state on any exception or incomplete read. A complete
snapshot with zero entries explicitly represents an empty store. A missing
summary row or a failed attempt never implies removal. Devices without a
known scope have null scope fields. In this case `last_attempt` reports
`unknown`, `unsupported` or `pending` at evaluation time. A sessionless
marker also has null scope fields. Pending transfers use their start time,
and an incomplete transfer after 24 hours reports `failed` and `timeout`. A `no_session` attempt can coexist with a
previous complete snapshot.

| HTTP | Consumer action |
| --- | --- |
| 401 | Stop and check expiry, revocation and the selected token. |
| 403 | Stop and verify the literal read scope. |
| 404 | Verify the device grant and refresh the summary. |
| 410 | Discard partial pages and refresh the summary for the latest snapshot. |
| 422 | Check the limit and UUID. Restart pagination after server secret rotation. |
| 429 | Delay the next request by at least the supplied `Retry-After` delay. The SDK exposes `EndpointPlatformResponseError.retry_after_seconds`. |
| 503 or timeout | Keep the prior snapshot and retry with bounded backoff. |

For a service error retain only its safe `code` and `correlation_id` for triage.
Avoid request/response dumps, secret headers and serialized entries in logs.

## Rotate or withdraw access

Issue an expiring replacement on the same client with only the read scope.
Switch the secret atomically, verify an authenticated scopes request, then
revoke the old credential using `revoke_service_credential` in an audited
transaction. Confirm the old token returns 401. For emergency withdrawal,
disable the dedicated client immediately and revoke its credentials.

Remove a single device grant in a reviewed transaction with the same bound
identifiers. Verify that even the next page of a previously available snapshot
returns 404. This preserves the inventory and the consumer's prior records.

```sql
DELETE FROM certificate_grants
WHERE service_client_id = :service_client_id AND device_id = :device_id
RETURNING service_client_id, device_id;
```
