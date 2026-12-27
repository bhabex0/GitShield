
package gitguard.policies

deny[msg] {
    input.finding.severity == "critical"
    msg := sprintf("Critical vulnerability blocked: %s (%s)", [input.finding.rule_id, input.finding.file_path])
}

warn[msg] {
    input.finding.severity == "high"
    msg := sprintf("High severity finding: %s", [input.finding.rule_id])
}
