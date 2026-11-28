-- Exact Lab516 observer attempt following the Lab517 operator reconciliation.
-- A distinct verdict from verify_lab497_provider.sql, which requires a device terminal report.
BEGIN READ ONLY;
WITH scope AS (
    SELECT 'd002b2e1-50fa-427f-bcfd-f687cfe7b3f8'::uuid AS device,
           'f6fbdc8e-0aaa-496b-96db-a2433bae174e'::uuid AS assignment,
           '7fb5ccc4-29b5-4900-b8d5-d98eee7b65c1'::uuid AS attempt,
           '2511e4e0-a65d-4004-a454-26bf44b37920'::uuid AS release,
           '234f6123-683b-416a-a937-b116ad8c646e'::uuid AS operation,
           '2d7e45f9-ed7c-44a5-8501-b4a05e28178c'::uuid AS hold_audit,
           '03ea662f-483c-5610-bd24-0eb01f3c80e5'::uuid AS generation,
           'd6788b7a-aacd-5328-9107-f7986186f98b'::uuid AS source_event,
           'a14037b3-45bd-5482-8c28-f44ccba3d53d'::uuid AS target_event,
           '689e1d9dc0dcbd0e1943e98f27cfa88cc36fe99dbf9316e58e54d4292a1fc26f' AS target_msi,
           'f0d1d7cf2f9b59052f35bd0ba0188f8e49cc9649' AS target_revision
), exact_job AS (
    SELECT j.*
    FROM scope s JOIN setup_update_assignments j ON j.id = s.assignment
    JOIN setup_update_releases r ON r.id = j.release_id
    WHERE j.device_id = s.device AND j.attempt_id = s.attempt AND r.id = s.release
      AND j.source_foundation_version = '3.2.192' AND j.source_core_version = '3.2.192'
      AND j.source_client_version = '1.0.8' AND j.source_msi_sha256 IS NULL
      AND r.version = '3.2.205' AND r.msi_sha256 = s.target_msi AND r.source_revision = s.target_revision
      AND r.sha256 = 'e4acd9c00630b1c468a1b4d8ab1db07134d9160fa07b3cd3036f6c51692bef4a'
), app_audits AS (
    SELECT a.* FROM audit_events a CROSS JOIN scope s
    WHERE a.object_kind = 'setup_update_assignment' AND a.object_identifier = s.assignment::text
), verdict AS (
    SELECT current_database() = 'endpoint_lab498' AS database_matches,
           (SELECT count(*) FROM exact_job) AS original_job_rows,
           EXISTS (SELECT 1 FROM exact_job j WHERE j.last_report::jsonb =
               jsonb_build_object('attempt_id', s.attempt, 'phase', 'recovery_required',
                                  'safe_code', 'setup_outcome_unknown', 'proof', NULL))
           AND EXISTS (SELECT 1 FROM app_audits a WHERE a.id = s.hold_audit
               AND a.action = 'setup_updates.recovery_required' AND a.actor_kind = 'agent'
               AND a.actor_identifier = s.device::text AND a.request_id = s.attempt::text
               AND a.details->>'safe_code' = 'setup_outcome_unknown') AS original_hold_preserved,
           (SELECT count(*) FROM app_audits WHERE action = 'setup_updates.lab517_attested_outer_exit') AS operator_audit_rows,
           (SELECT count(*) FROM app_audits WHERE action = 'setup_updates.failed') AS device_terminal_audit_rows,
           EXISTS (SELECT 1 FROM exact_job j JOIN app_audits a ON a.created_at = j.finished_at
               WHERE j.status = 'failed' AND j.safe_code = 'native_failed_target_recovered'
                 AND a.action = 'setup_updates.lab517_attested_outer_exit' AND a.actor_kind = 'system'
                 AND a.actor_identifier = 'pve1-vm517-root-platform-operator'
                 AND a.request_id = 'lab517-reconcile-' || s.attempt::text
                 AND a.details->>'attempt_id' = s.attempt::text
                 AND a.details->>'operation_id' = s.operation::text
                 AND a.details->>'event_id' = s.target_event::text AND a.details->>'generation_id' = s.generation::text
                 AND a.details->>'outer_exit' = '21' AND a.details->>'native_msi_exit' = '0'
                 AND a.details->>'previous_safe_code' = 'setup_outcome_unknown'
                 AND a.details->>'helper_sha256' = '9d78976588748a040199e08971e7cd3cfe3e04e21516acee1c04135ffaa1f294'
                 AND a.details->>'witness_sha256' = '005a1052aeefc29172e017c257579cd8275c620ff370311ba8f0020ac8078bfc'
                 AND a.details->>'capture_sha256' = 'bdbde9d953cad6064a4f5834f9017b71cf09e39fd87834516eb6a32fcbf7c29c'
                 AND a.details->>'proof_sha256' ~ '^[0-9a-f]{64}$') AS recorded_operator_exit21,
           (SELECT count(*) FROM installation_events WHERE device_id = s.device) AS installation_event_rows,
           (SELECT count(*) FROM audit_events WHERE action = 'installation.installed'
              AND object_kind = 'installation_event' AND object_identifier = s.target_event::text
              AND actor_kind = 'device' AND actor_identifier = s.device::text) AS target_event_audit_rows,
           EXISTS (
               SELECT 1 FROM installation_events e
               JOIN installation_events p ON p.id = e.previous_event_id AND p.device_id = e.device_id
                 AND p.generation_id = e.generation_id AND p.source_credential_id = e.source_credential_id
               JOIN installation_states i ON i.device_id = e.device_id AND i.event_id = e.id
               WHERE e.id = s.target_event AND p.id = s.source_event AND e.device_id = s.device
                 AND e.generation_id = s.generation AND i.generation_id = s.generation
                 AND e.sequence = 2 AND p.sequence = 1 AND i.sequence = 2 AND i.state = 'installed'
                 AND i.received_at = e.received_at AND e.action = 'installed' AND p.action = 'installed'
                 AND p.payload->'native'->>'version' = '3.2.192'
                 AND p.payload->'native'->>'msi_sha256' = '32d3888e7ee1ddbe15dc262200ac4365ea3279cbd52bab02077d0dde5e6ae1ff'
                 AND p.payload->'native'->>'source_revision' = '050b541ff0783678ef34df804455ba7f602660a6'
                 AND e.payload->'native'->>'version' = '3.2.205'
                 AND e.payload->'native'->>'msi_sha256' = s.target_msi
                 AND e.payload->'native'->>'source_revision' = s.target_revision
                 AND e.payload->'native'->>'exit_code' = '0' AND p.payload->'native'->>'exit_code' = '0'
                 AND NOT EXISTS (
                     SELECT 1 FROM (VALUES (e.id, e.sequence, e.acknowledgement, e.received_at),
                                           (p.id, p.sequence, p.acknowledgement, p.received_at))
                         AS ack(event_id, sequence, body, received)
                     WHERE ack.body->>'schema_version' IS DISTINCT FROM 'endpoint_installation_event_ack_v1'
                        OR (ack.body->>'received_at')::timestamptz IS DISTINCT FROM ack.received
                        OR (ack.body::jsonb - 'received_at' - 'schema_version') IS DISTINCT FROM
                           jsonb_build_object('device_id', s.device, 'generation_id', s.generation,
                             'event_id', ack.event_id, 'sequence', ack.sequence, 'state', 'installed')
                 )
           ) AS exact_ack_lineage,
           (SELECT count(*) FROM setup_update_assignments WHERE device_id = s.device
             AND status IN ('assigned','downloading','verified','installing','verifying','recovery_required')) AS active_setup_slots,
           (SELECT count(*) FROM setup_update_preparations WHERE device_id = s.device
             AND status IN ('preparing_client','restoring_core','recovering_client','recovering_source')) AS active_preparations,
           (SELECT count(*) FROM update_targets WHERE device_id = s.device
             AND status IN ('assigned','requested','scheduled')) AS active_core_targets
    FROM scope s
)
SELECT verdict.*,
       database_matches AND original_job_rows = 1 AND original_hold_preserved AND recorded_operator_exit21
       AND operator_audit_rows = 1 AND device_terminal_audit_rows = 0 AND installation_event_rows = 2
       AND target_event_audit_rows = 1 AND exact_ack_lineage
       AND active_setup_slots = 0 AND active_preparations = 0 AND active_core_targets = 0 AS provider_pass
FROM verdict;
COMMIT;
