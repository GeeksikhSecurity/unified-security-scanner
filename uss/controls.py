"""Which framework controls each rule gives evidence for.

These are this project's own mappings. They support a review; they are not a
certification by the OpenSSF, the AAIF or the NCSC.
"""

PREFIXES = {
    "secret-": ["OSPS-BR-07.01", "NCSC-5", "AAIF-BPG-2"],
    "pipeline-": ["OSPS-QA-03.01", "NCSC-6", "NCSC-7"],
    "trust-": ["NCSC-5", "NCSC-6", "AAIF-BPG-2"],
    "zizmor-": ["OSPS-AC-04.01", "OSPS-BR-01.03", "NCSC-6"],
    "osv-": ["OSPS-VM-05.03", "NCSC-6", "NCSC-7"],
    "code-": ["OSPS-VM-06.02", "NCSC-3", "NCSC-7"],
    "file-": ["OSPS-VM-06.02", "NCSC-3", "NCSC-7"],
    "mcp-": ["AAIF-BPG-3.1", "AAIF-BPG-3.3", "NCSC-4", "NCSC-7"],
    "skill-": ["AAIF-BPG-3.2.1", "NCSC-4"],
    "repo-": ["OSPS-QA-02.01", "NCSC-5"],
}


def controls_for(rule: str) -> list[str]:
    for prefix, controls in PREFIXES.items():
        if rule.startswith(prefix):
            return list(controls)
    return []
