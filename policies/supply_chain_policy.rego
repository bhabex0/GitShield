
package gitguard.policies

deny[msg] {
    input.dependency.typosquat == true
    msg := sprintf("Typosquatting detected: %s resembles %s", [input.dependency.name, input.dependency.similar_to])
}

deny[msg] {
    input.dependency.unpinned == true
    input.context.environment == "production"
    msg := sprintf("Unpinned dependency in production: %s@%s", [input.dependency.name, input.dependency.version])
}

warn[msg] {
    input.dependency.git_no_commit == true
    msg := sprintf("Git dependency without commit hash: %s", [input.dependency.name])
}
