
package gitguard.policies

deny[msg] {
    input.license.type == "copyleft"
    input.context.environment == "production"
    msg := sprintf("Copyleft license %s not allowed in production", [input.license.name])
}

warn[msg] {
    input.license.type == "proprietary"
    msg := sprintf("Proprietary license detected: %s", [input.license.name])
}
