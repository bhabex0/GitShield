
package gitguard.policies

deny[msg] {
    input.finding.category == "secret"
    input.finding.severity in ["critical", "high"]
    msg := sprintf("Secret leak blocked: %s in %s", [input.finding.rule_id, input.finding.file_path])
}
