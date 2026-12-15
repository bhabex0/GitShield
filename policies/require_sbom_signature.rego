
package gitguard.policies

deny[msg] {
    input.artifact.type == "container_image"
    not input.artifact.signed
    msg := "Container image must be signed with Cosign"
}

deny[msg] {
    input.artifact.type == "sbom"
    not input.artifact.signed
    msg := "SBOM must be signed with Cosign"
}
