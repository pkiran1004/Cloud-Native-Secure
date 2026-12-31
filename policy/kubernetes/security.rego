package main

containers contains container if {
    input.kind == "Deployment"
    container := input.spec.template.spec.containers[_]
}

deny contains msg if {
    container := containers[_]
    object.get(object.get(container, "securityContext", {}), "privileged", false)
    msg := sprintf("Container %q must not be privileged", [container.name])
}

deny contains msg if {
    container := containers[_]
    object.get(object.get(container, "securityContext", {}), "allowPrivilegeEscalation", true) != false
    msg := sprintf("Container %q must explicitly disallow privilege escalation", [container.name])
}

deny contains msg if {
    container := containers[_]
    not container.resources.limits
    msg := sprintf("Container %q must define resource limits", [container.name])
}

deny contains msg if {
    container := containers[_]
    not container.resources.requests
    msg := sprintf("Container %q must define resource requests", [container.name])
}

deny contains msg if {
    container := containers[_]
    not container.securityContext.runAsNonRoot
    msg := sprintf("Container %q must run as non-root", [container.name])
}

deny contains msg if {
    container := containers[_]
    not container.securityContext.readOnlyRootFilesystem
    msg := sprintf("Container %q must use a read-only root filesystem", [container.name])
}

deny contains msg if {
    container := containers[_]
    context := object.get(container, "securityContext", {})
    capabilities := object.get(context, "capabilities", {})
    drop := object.get(capabilities, "drop", [])
    not "ALL" in drop
    msg := sprintf("Container %q must drop all Linux capabilities", [container.name])
}

deny contains msg if {
    input.kind == "Deployment"
    context := object.get(input.spec.template.spec, "securityContext", {})
    seccomp := object.get(context, "seccompProfile", {})
    object.get(seccomp, "type", "") != "RuntimeDefault"
    msg := "Deployment pods must use seccomp RuntimeDefault"
}
