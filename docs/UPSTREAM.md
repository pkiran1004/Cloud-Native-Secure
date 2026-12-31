# Upstream attribution and adaptation

This repository adapts the MIT-licensed [Cloud-Native Security Platform](https://github.com/Arhavinth/cloud-native-security-platform) by Arhavinth.

- Original branch: `master`
- Imported commit: [263fe40638f6c8c6337f8a97a3f0242d53fdd7c4](https://github.com/Arhavinth/cloud-native-security-platform/commit/263fe40638f6c8c6337f8a97a3f0242d53fdd7c4)
- Original copyright and full MIT terms are retained verbatim in `LICENSE`.
- This is an independent learning adaptation, not an upstream-supported distribution.

Changes in this adaptation:

- Updated GitOps repository, target branch, local image naming and separate namespaces.
- Replaced upstream hardcoded registry references with reproducible local builds.
- Added a dashboard, clearly labeled synthetic evidence, export, robust telemetry handling, bounded LLM requests, and evidence-grounded severity.
- Added explicit blocking security gates, two image builds and SBOM artifacts, and separate manually triggered GHCR publishing.
- Added Kubernetes hardening, dedicated monitoring RBAC, optional Grafana/Ollama, and safer test clients.
- Added a cross-platform Kind bootstrap script, regression tests, architecture documentation, troubleshooting, and validation snapshots.
- Removed the upstream containerd config file that was tied to its particular registry setup; optional Terraform now defines a host-local registry only.
