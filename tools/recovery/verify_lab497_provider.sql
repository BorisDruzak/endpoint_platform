-- Run locally against the isolated VM498 provider in a read-only transaction.
-- Pins identify the original assignment and operation on the paired guest.
-- Event ID is UUIDv5(namespace used by .205, 626f49da-7be0-42fc-b983-8777fe7fe08f:installed).
-- A committed event and its unique audit record measure server-side effects.
WITH scope AS (
    SELECT 'd002b2e1-50fa-427f-bcfd-f687cfe7b3f8' AS device,
           'c2153a16-af63-41c2-905b-62f751452f31' AS assignment,
           '4919d033-95fc-434f-8e43-ed0623e9aaba' AS attempt,
           '2511e4e0-a65d-4004-a454-26bf44b37920' AS release_id,
           '4362598b-392d-5fca-97bd-aeda72c6976a' AS installed_event,
           '32d3888e7ee1ddbe15dc262200ac4365ea3279cbd52bab02077d0dde5e6ae1ff' AS source_msi,
           '689e1d9dc0dcbd0e1943e98f27cfa88cc36fe99dbf9316e58e54d4292a1fc26f' AS target_msi,
           'f0d1d7cf2f9b59052f35bd0ba0188f8e49cc9649' AS revision
), job AS (
    SELECT j.*, j.last_report -> 'proof' AS proof
    FROM setup_update_assignments j
    JOIN setup_update_releases r ON r.id = j.release_id
    CROSS JOIN scope s
    WHERE CAST(j.id AS text) = s.assignment AND CAST(j.attempt_id AS text) = s.attempt
      AND CAST(j.device_id AS text) = s.device AND CAST(r.id AS text) = s.release_id
      AND j.source_foundation_version = '3.2.192' AND j.source_core_version = '3.2.192'
      AND r.version = '3.2.205' AND r.msi_sha256 = s.target_msi AND r.source_revision = s.revision
      AND r.sha256 = 'e4acd9c00630b1c468a1b4d8ab1db07134d9160fa07b3cd3036f6c51692bef4a'
), target_events AS (
    SELECT e.*
    FROM installation_events e CROSS JOIN scope s
    WHERE CAST(e.device_id AS text) = s.device AND e.action = 'installed'
      AND e.payload -> 'native' ->> 'version' = '3.2.205'
), checks AS (
    SELECT EXISTS (SELECT 1 FROM job) AS original_job,
        EXISTS (
            SELECT 1 FROM job WHERE status = 'failed' AND safe_code = 'native_failed_target_recovered'
              AND started_at IS NOT NULL AND finished_at IS NOT NULL
              AND last_report ->> 'attempt_id' = s.attempt AND last_report ->> 'phase' = 'failed'
              AND last_report ->> 'safe_code' = safe_code AND proof ->> 'native_phase' = 'accepted'
              AND CAST(proof -> 'exit_code' AS text) = '21' AND proof ->> 'msi_sha256' = s.target_msi
              AND proof ->> 'source_revision' = s.revision AND proof ->> 'core_version' = '3.2.205'
              AND proof ->> 'foundation_version' = '3.2.205'
              AND CAST(proof -> 'soak' ->> 'duration_seconds' AS numeric) >= 180
              AND CAST(proof -> 'soak' ->> 'samples' AS integer) >= 6
              AND CAST(proof -> 'soak' ->> 'sensor_count' AS integer) >= 1
              AND CAST(proof -> 'soak' -> 'connected' AS text) = 'true'
        ) AND (SELECT count(*) FROM audit_events WHERE action = 'setup_updates.failed'
              AND object_kind = 'setup_update_assignment' AND object_identifier = s.assignment
              AND request_id = s.attempt AND actor_identifier = s.device) = 1 AS terminal_exit21,
        -- Mirrors active_chain_devices, including manual holds and Core preparations.
        NOT EXISTS (SELECT 1 FROM setup_update_assignments WHERE CAST(device_id AS text) = s.device
            AND status IN ('assigned','downloading','verified','installing','verifying','recovery_required'))
        AND NOT EXISTS (SELECT 1 FROM setup_update_preparations WHERE CAST(device_id AS text) = s.device
            AND status IN ('preparing_client','restoring_core','recovering_client','recovering_source')) AS no_active_slot,
        (SELECT count(*) FROM target_events) = 1 AND EXISTS (
            SELECT 1 FROM target_events e
            JOIN installation_events p ON p.id = e.previous_event_id
              AND p.device_id = e.device_id AND p.generation_id = e.generation_id
            WHERE CAST(e.id AS text) = s.installed_event AND e.sequence = 2
              AND p.sequence = 1 AND p.action = 'installed' AND p.payload -> 'native' ->> 'version' = '3.2.192'
              AND p.payload -> 'native' ->> 'msi_sha256' = s.source_msi
              AND e.payload -> 'native' ->> 'msi_sha256' = s.target_msi
              AND e.payload -> 'native' ->> 'source_revision' = s.revision
              AND CAST(e.payload -> 'native' -> 'exit_code' AS text) = '0'
              AND e.acknowledgement ->> 'state' = 'installed'
              AND e.acknowledgement ->> 'device_id' = s.device
              AND e.acknowledgement ->> 'event_id' = s.installed_event
              AND e.acknowledgement ->> 'generation_id' = CAST(e.generation_id AS text)
              AND CAST(e.acknowledgement -> 'sequence' AS text) = '2'
        ) AND (SELECT count(*) FROM audit_events WHERE action = 'installation.installed'
            AND object_kind = 'installation_event' AND object_identifier = s.installed_event
            AND actor_identifier = s.device) = 1 AS event_committed_once
    FROM scope s
)
SELECT original_job, terminal_exit21, no_active_slot, event_committed_once,
       original_job AND terminal_exit21 AND no_active_slot AND event_committed_once AS provider_pass
FROM checks;
