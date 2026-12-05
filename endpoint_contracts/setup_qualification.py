"""Evidence identifiers shared by Windows Setup qualification and release tools."""

SUPPORT_QUALIFICATION_FROM = (3, 2, 290)
NATIVE_QUALIFICATION_EVIDENCE = 'native0_sensor_source_verified'
SUPPORT_QUALIFICATION_EVIDENCE = 'native0_sensor_source_support_verified'


def windows_qualification_evidence_code(target_version: tuple[int, ...]) -> str:
    if target_version >= SUPPORT_QUALIFICATION_FROM:
        return SUPPORT_QUALIFICATION_EVIDENCE
    return NATIVE_QUALIFICATION_EVIDENCE
