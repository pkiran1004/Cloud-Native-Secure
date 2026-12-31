# Cloud Native Secure

**AI-assisted DevSecOps & GitOps lab | Kubernetes runtime security | Local LLM**

[![Security Pipeline](https://github.com/pkiran1004/Cloud-Native-Secure/actions/workflows/security-pipeline.yml/badge.svg)](https://github.com/pkiran1004/Cloud-Native-Secure/actions/workflows/security-pipeline.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

Cloud Native Secure is an independent, local-first security engineering lab for practicing the complete software delivery lifecycle: code scanning, reproducible Docker builds, Kubernetes workload identity, Istio authorization, metrics, human-reviewed security investigation, and local generative AI. It is designed as a practical DevOps portfolio project, not a production security product.

**Start here:** [Quick setup](Setup.txt) · [Architecture](docs/ARCHITECTURE.md) · [Upstream attribution](docs/UPSTREAM.md) · [Validation](#validation-and-snapshots)

## What makes this adaptation different

| Capability | What the project implements |
|---|---|
| DevSecOps CI | Regression tests, Gitleaks, Semgrep, Checkov, OPA/Conftest, Trivy configuration and dependency/image checks |
| Supply chain | Separate non-root Alpine-based app and analyst image builds, CycloneDX SBOMs, explicit GHCR publication after passing gates |
| Kubernetes | Dedicated Kind cluster, non-root containers, resource limits, readiness checks and explicit service accounts |
| GitOps | Argo CD application pointing to this repository, manual sync to support reviewed changes |
| Runtime zero-trust lab | Istio Ambient mTLS, allow-listed workload identity and a controlled denied request |
| Security observability | Scoped Prometheus discovery and optional provisioned Grafana dashboard |
| AI analyst | Local Qwen via Ollama, structured validation, bounded evidence, advisory assessments |
| Dashboard | Demo/live source selector, counter summaries, evidence table, JSON export and investigation checklist |
| Reproducibility | Cross-platform Python bootstrap; isolated kubeconfig; optional local registry with Terraform |

## System architecture

```mermaid
flowchart TD
    A[Developer: push or pull request] --> B[GitHub Actions]
    B --> C[Tests + SAST + secrets + IaC + OPA]
    C --> D[Build two images + image scans + SBOM]
    D --> E[Optional GHCR publish]
    A --> F[GitOps manifests]
    F --> G[Argo CD manual sync]
    G --> H[Dedicated Kubernetes cluster]
    H --> I[Istio Ambient: mTLS and allow policy]
    I --> J[Protected demo API]
    I --> K[ztunnel denial telemetry]
    K --> L[Prometheus]
    L --> M[Grafana dashboard]
    L --> N[FastAPI security analyst]
    N --> O[Local Ollama / Qwen]
    N --> P[Security dashboard and JSON export]
    P --> Q[Human review and approved Git changes]
    Q --> F
```

Local development uses images built and loaded into Kind, not the upstream author's registry. GHCR publication is an optional manual step; deploying those public/private registry images requires a reviewed manifest update and appropriate registry access.

## Validation and snapshots

These are **rendered transcripts of actual local test and FastAPI TestClient output**, not live Kubernetes or model screenshots. The demo counters are deliberately synthetic.

![Actual regression test output](docs/screenshots/regression-tests.png)

![Actual demo API output showing synthetic data](docs/screenshots/api-demo-response.png)

| Check | Status at adaptation |
|---|---|
| Python regression + API + manifest assertions | 21 passed; two dependency deprecation warnings |
| Python compilation | Passed |
| YAML parsing | Passed |
| Dashboard desktop/mobile browser capture | Capture script provided; browser unavailable in the validation environment |
| Docker / Kubernetes / Istio / Ollama integration | Requires execution on your local machine |
| GitHub Actions security scanners | Configured; inspect actual Actions run rather than assuming success |

To capture real desktop and mobile dashboard screenshots after starting it locally, run:

```powershell
.\.venv\Scripts\python.exe -m pip install playwright
.\.venv\Scripts\python.exe -m playwright install chromium
.\.venv\Scripts\python.exe scripts/capture_demo.py
```

This writes `docs/screenshots/dashboard-desktop.png` and `dashboard-mobile.png`. These captures show the explicitly labeled demo mode. For a live-cluster portfolio capture, first run the exercise, inspect Prometheus and AI output, and capture the live mode manually.

## Technologies

- **App and UI:** Python 3.12, FastAPI, Pydantic, HTML/CSS/JavaScript
- **AI:** Ollama, Qwen 2.5 3B, JSON schema validation, evidence-based normalization
- **CI and supply chain:** GitHub Actions, Docker, GHCR, CycloneDX SBOM
- **Security:** Trivy, Semgrep, Gitleaks, Checkov, Conftest/OPA
- **Infrastructure:** Kind, Kubernetes, Helm, Terraform (optional registry)
- **CD and networking:** Argo CD, Istio Ambient, mTLS, service accounts, authorization policy
- **Observability:** Prometheus, ztunnel metrics, Grafana

## 1. Prerequisites

- Git, Python 3.12, Docker Desktop in Linux-container mode (or Docker Engine).
- For the full cluster lab: Kind, kubectl, Helm, internet access to container and chart registries.
- Full CPU-based model lab: suggested 16 GB system RAM with roughly 8–12 GB available to Docker, plus storage for images and the model. Smaller systems can use demo mode or skip optional services.
- Choose compatible Kubernetes and Istio versions; an installed Kind default image and current chart release are not guaranteed to be mutually supported. Use the bootstrap version options when needed.
- Install Terraform only for the optional local registry exercise.

No paid cloud resources, API keys, AWS account, or external LLM provider are required for the local lab. Public downloads may be needed during initial setup.

## 2. Clone and run the local dashboard

Windows PowerShell:

```powershell
git clone https://github.com/pkiran1004/Cloud-Native-Secure.git
cd Cloud-Native-Secure
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements-dev.txt
.\.venv\Scripts\python.exe -m pytest -q
.\.venv\Scripts\python.exe -m uvicorn app.main:app --app-dir ai-security --host 127.0.0.1 --port 8001
```

Linux/macOS: use `.venv/bin/python` in place of `.\.venv\Scripts\python.exe`.

Open **[http://127.0.0.1:8001](http://127.0.0.1:8001)** for the dashboard. Local demo mode requires no cluster or model. Swagger docs are at [http://127.0.0.1:8001/docs](http://127.0.0.1:8001/docs) (may require CDN access).

Stop the server with Ctrl+C before starting the Kubernetes port-forward on the same port.

## 3. Build the dedicated Kubernetes security lab

From the repository root:

```powershell
python scripts/lab.py up
python scripts/lab.py status
python scripts/lab.py verify
python scripts/lab.py ui
```

The bootstrap provisions a named Kind cluster **cloud-native-secure**, a dedicated kubeconfig at `.cns-kubeconfig`, installs Istio Ambient, builds both images locally, and deploys the protected app, authorized and unauthorized test clients, Prometheus and analyst.

To include the full AI and GitOps stack, use:

```powershell
python scripts/lab.py up --with-ollama --with-grafana --gitops
```

This may download several GB of images/model weights. The optional Ollama workload uses temporary model storage; re-creating its pod requires another model pull. The model runs locally and sends no data to an external LLM provider. Helm charts may be pinned explicitly through the bootstrap's `--istio-version` and `--node-image` options.

Open the dashboard, select **Live cluster**, refresh after Prometheus scraping, and then choose **Generate AI assessment**. If the model isn't deployed, evidence retrieval still works but AI analysis will return a clear error. A single request analyzes at most three highest-counter series.

### Controlled security exercise

The script sends an allowed request from one identity and a request from an unauthorized test identity. The latter must fail; confirm that it is a policy denial with telemetry rather than treating any connectivity failure as proof.

```powershell
kubectl --kubeconfig .cns-kubeconfig --context kind-cloud-native-secure -n cns-demo get pods,svc
kubectl --kubeconfig .cns-kubeconfig --context kind-cloud-native-secure -n cns-demo exec deploy/security-test-client -- curl -fsS --max-time 10 http://security-demo-api:8080/
kubectl --kubeconfig .cns-kubeconfig --context kind-cloud-native-secure -n cns-demo exec deploy/unauthorized-test-client -- curl -fsS --max-time 10 http://security-demo-api:8080/
```

Expected **test objective**, not an already verified cluster result:
- Authorized client reaches the API.
- Unauthorized identity is denied.
- Prometheus collects positive Istio DENY counter samples.
- AI assessment describes evidence without inferring a successful breach or recommending that controls be disabled.

## 4. Monitoring and GitOps

Use separate terminals for port forwards. Grafana and Argo CD must have been installed with the corresponding options.

```powershell
kubectl --kubeconfig .cns-kubeconfig --context kind-cloud-native-secure -n monitoring port-forward --address 127.0.0.1 svc/prometheus 9090:9090
kubectl --kubeconfig .cns-kubeconfig --context kind-cloud-native-secure -n monitoring port-forward --address 127.0.0.1 svc/grafana 3000:3000
kubectl --kubeconfig .cns-kubeconfig --context kind-cloud-native-secure -n argocd port-forward --address 127.0.0.1 svc/argocd-server 8080:443
```

| Service | URL | Purpose |
|---|---|---|
| Security analyst | http://127.0.0.1:8001 | Demo/live evidence and AI assessment |
| Prometheus | http://127.0.0.1:9090 | Query telemetry and scrape targets |
| Grafana | http://127.0.0.1:3000 | Security folder, provisioned Istio counter dashboard (local viewer) |
| Argo CD | https://127.0.0.1:8080 | Inspect and manually sync the GitOps application |

The local-only Grafana configuration permits anonymous **viewer** access, with no public exposure. Do not reuse it in production. For Argo CD, retrieve its initial admin credential from your own lab using the documented Argo CD installation flow, and never commit it.

Example PromQL:

```promql
istio_tcp_connections_failed_total{response_flags="DENY"}
```

These are cumulative counters, not unique security incidents; they may reset on workload restarts. Review telemetry and ztunnel logs before drawing a conclusion.

## 5. CI/CD and release gates

The [Security Pipeline](.github/workflows/security-pipeline.yml) runs on pull requests and pushes to `main`. It is designed to fail on regression tests, secrets, findings selected by the configured SAST/IaC/policy/Trivy gates, or image vulnerabilities classified HIGH/CRITICAL.

```mermaid
flowchart LR
    A[Commit / PR] --> B[Tests and policy checks]
    B --> C{Checks pass?}
    C -->|No| X[Block build; fix findings]
    C -->|Yes| D[Build app and analyst]
    D --> E[SBOM + image scan]
    E --> F{Pass?}
    F -->|No| X
    F -->|Yes| G[Artifacts]
    G -->|manual main workflow publish| H[GHCR]
    H --> I[Reviewed digest update]
    I --> J[Argo CD sync]
```

The optional publication job is run manually from GitHub Actions using the `publish` input on the main branch. It uses the repository token for GHCR and publishes the exact scanned images. It does not force-push or automatically change manifests. Release promotion should use immutable image digests and a reviewed PR; set the applicable image pull policy and ensure cluster registry access.

**Important:** The security gates are intended to fail closed. The first CI run exposed inherited base-image vulnerabilities; the Dockerfiles now use a smaller Alpine runtime and upgrade available packages without weakening the scan gates. Fresh scan databases and third-party tool updates may reveal issues or require remediation. Check workflow logs; do not weaken gates just to make a badge green. Production practices should pin all actions to verified commit SHAs, pin container base image digests, sign artifacts, and use reviewed exception policies.

## 6. API endpoints

| Method | Endpoint | Purpose |
|---|---|---|
| GET | `/` | Dashboard |
| GET | `/health` | Analyst process health and configured model (not dependency readiness) |
| GET | `/demo/evidence` | Clearly marked synthetic example data |
| GET | `/evidence/denied-connections` | Actual positive DENY counters from Prometheus |
| GET | `/analyze/denied-connections` | Deterministic evidence review |
| POST | `/ai/analyze-denied-connections` | Schema-checked local LLM assessment |
| POST | `/analyze` | Legacy unverified caller-supplied finding analysis |
| GET | `/docs` | OpenAPI documentation |

Backend connection defaults require HTTPS. The dedicated local Kind deployment explicitly opts in to HTTP via `CNS_ALLOW_LOCAL_HTTP=true` only for allowlisted cluster-only service names; local manual integrations may use the documented localhost addresses. The lab HTTP channel is not suitable for sensitive or production traffic.

The analyst is an advisory service; it has no Kubernetes write capability, and does not disable authorization policies or automatically execute model recommendations.

## 7. Optional infrastructure-as-code exercise

Terraform provisions an isolated host-only Docker registry at `localhost:5050`. This is **not** required by the default Kind bootstrap.

```powershell
cd infrastructure/terraform
terraform init
terraform validate
terraform plan
terraform apply
terraform output
# When finished, remove only these managed resources:
terraform destroy
cd ../..
```

Review the plan before applying. The registry is an unauthenticated local learning resource bound to loopback; it is not used for public deployment.

## Project layout

```text
Cloud-Native-Secure/
├── .github/workflows/security-pipeline.yml
├── application/                 # Protected FastAPI workload
├── ai-security/                 # Analyst, dashboard, tests and K8s manifests
├── kubernetes/
│   ├── base/                    # Demo, workload identity, mTLS, allow policy
│   └── lab/                     # Namespaces, Prometheus RBAC, Ollama, Grafana
├── argocd/application.yaml      # GitOps source and destination
├── infrastructure/terraform/    # Optional local registry
├── policy/kubernetes/           # Blocking policy-as-code
├── prometheus-config.yaml
├── prometheus.yaml
├── scripts/                     # Bootstrap and screenshot capture
├── tests/                       # Cross-file configuration tests
├── docs/                        # Architecture, upstream attribution, snapshots
├── requirements-dev.txt
├── Setup.txt
├── LICENSE
└── README.md
```

## Troubleshooting

| Symptom | What to check |
|---|---|
| Dashboard unavailable | Confirm Uvicorn or the port-forward is running; port 8001 must be free. |
| ImagePullBackOff | Local images must be loaded into the dedicated Kind cluster. Re-run builds; if multiarch load fails, save/load an architecture-specific image archive. |
| Istio workloads not ready | Check Kubernetes/Istio compatibility and Helm release status; inspect istiod, CNI, ztunnel pods. |
| Allowed request fails | Check test client service account, workload identity, namespace enrollment, service and authorization policy. |
| DENY counter empty | Run the controlled denial exercise and wait for scrape; check ztunnel metrics target in Prometheus. |
| LLM timeout or 502 | Verify `ollama` rollout, model availability (`ollama list` inside pod), available memory and service DNS. |
| GitOps OutOfSync | Verify this repository URL, main branch, path, local loaded images and intended manual sync. |
| CI failures | Read the specific scanner and test logs, fix the underlying finding and rerun. |

## Clean up

```powershell
python scripts/lab.py down --confirm
```

This deletes only the named Kind lab cluster and its dedicated kubeconfig. Ollama/Grafana data in the lab is temporary. If optional Terraform resources were applied, destroy those separately after reviewing the Terraform plan.

## Interview and portfolio evidence

Once you have personally deployed and validated the lab, document:

- A successful pipeline and its SBOM/security reports; an intentionally blocked insecure change.
- An Argo CD sync and a reviewed manifest rollback.
- One allowed and one policy-denied workload request, with corresponding metrics.
- A real local-model assessment and a record of how you validated it.
- Your measured deployment time, test coverage, triage time and failure-recovery observations.

Do not claim production deployment, invented performance improvements, or someone else's implementation as sole authorship. State your specific modifications and test evidence.

## Security and license

This is an educational, isolated security engineering lab. **No production readiness or real incident detection guarantees.** API services have no external authentication and should only be used with local port forwarding in a trusted environment. See [architecture and operational boundaries](docs/ARCHITECTURE.md).

Adapted from [Arhavinth/cloud-native-security-platform](https://github.com/Arhavinth/cloud-native-security-platform), under the original MIT license. Full copyright and permission notice retained in [LICENSE](LICENSE); adaptation details are in [docs/UPSTREAM.md](docs/UPSTREAM.md).
