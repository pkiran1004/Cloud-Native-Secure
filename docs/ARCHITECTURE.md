# Architecture and operational boundaries

## Delivery and runtime flow

```mermaid
flowchart LR
  Git[GitHub main / PR] --> CI[GitHub Actions]
  CI --> Tests[Regression tests]
  CI --> Scan[SAST, secrets, IaC, policy]
  Tests --> Build[Build two Docker images]
  Scan --> Build
  Build --> Image[Trivy image gates + SBOM]
  Image -->|manual publish| Registry[GHCR]
  Git --> Argo[Argo CD manual sync]
  Argo --> K8s[Kind / cns-demo]
  Client[Allowed and denied test clients] --> Mesh[Istio Ambient + mTLS]
  Mesh --> API[Protected demo API]
  Mesh -->|ztunnel telemetry| Prom[Prometheus]
  Prom --> Graf[Grafana optional]
  Prom --> Analyst[FastAPI analyst]
  Analyst --> Ollama[Local Qwen model]
  Analyst --> UI[Private dashboard / reports]
  UI --> Review[Human review]
  Review -->|reviewed PR| Git
```

The registry publication path is independent of local Kind deployment: local
images are built on your workstation and loaded into the dedicated cluster. A
registry-based deployment requires a reviewed change from the local image
names to immutable registry references and an appropriate pull policy.

## Architecture decisions

| Decision | Rationale |
|---|---|
| Separate protected service and analyst images | Independent testing and versioning; the analyst cannot mutate Kubernetes. |
| Dedicated Kind cluster and kubeconfig | Avoid modifying an existing development cluster (e.g. OpsPilot). |
| ClusterIP services and loopback port forwards | Keep the unauthenticated lab dashboard and services off public networks. |
| Istio Ambient with explicit allow policy | Demonstrate workload identity, strict mTLS and least-privilege access. |
| Scoped Prometheus discovery role | Discover only Istio system pods instead of granting broad cluster access. |
| Blocking CI gates; optional explicit image publishing | Fail on selected findings before publishing, rather than treat scans as advisory only. |
| Local model output is advisory | Validate structured output and normalize denial claims; no automatic policy changes. |
| Demo data is marked synthetic | The dashboard can be evaluated without a cluster but never claims a real incident. |

## Evidence and limitations

- The PromQL expression reads positive `istio_tcp_connections_failed_total{response_flags="DENY"}` counter samples. Counter values are cumulative, may reset, and are not an event timeline or a count of unique security incidents.
- The evidence endpoint returns at most 100 highest-counter series; the AI endpoint reevaluates live data and analyzes up to three series per request. A denial does not prove compromise, malicious intent, or the exact reason for exclusion.
- Model responses are schema-validated and high-risk unsupported claims are replaced with evidence-based statements. A single local LLM is not a threat-detection or authorization authority.
- HTTP is disabled by default for upstream dependencies. The explicitly configured local lab allows only known loopback/cluster-only endpoints; use verified HTTPS for any other environment.
- The lab intentionally has no cloud credentials or public ingress; it is not hardened for multi-tenant or internet-facing use. Production work must add authentication, network policies supported by the chosen CNI, secrets management, storage, alerting, rate limits, signature/provenance verification, and HA.
- The `up` script installs public images and Helm charts. Select versions supported by the installed Kubernetes version. The workflow has blocking checks, but a new tool version or finding can fail CI; review and fix the actual finding.
