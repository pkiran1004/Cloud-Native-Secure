"""Cross-platform, dedicated Kind lab. All cluster commands use a dedicated kubeconfig."""
from __future__ import annotations

import argparse
import os
from pathlib import Path
import shutil
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
CLUSTER = "cloud-native-secure"
CONTEXT = f"kind-{CLUSTER}"
KUBECONFIG = ROOT / ".cns-kubeconfig"


def run(*args: str, capture: bool = False, check: bool = True) -> subprocess.CompletedProcess:
    print("+", " ".join(args), flush=True)
    return subprocess.run(
        args, cwd=ROOT, check=check, text=True, capture_output=capture,
        env={**os.environ, "KUBECONFIG": str(KUBECONFIG)},
    )


def kube(*args: str, **kwargs):
    return run("kubectl", "--kubeconfig", str(KUBECONFIG), "--context", CONTEXT, *args, **kwargs)


def helm(*args: str):
    return run("helm", "--kubeconfig", str(KUBECONFIG), "--kube-context", CONTEXT, *args)


def require(*names: str):
    missing = [name for name in names if not shutil.which(name)]
    if missing:
        raise SystemExit("Install the missing tools first: " + ", ".join(missing))


def up(args):
    require("docker", "kind", "kubectl", "helm")
    run("docker", "info", capture=True)
    current = run("kind", "get", "clusters", capture=True).stdout.splitlines()
    if CLUSTER not in current:
        create = ["kind", "create", "cluster", "--name", CLUSTER, "--kubeconfig", str(KUBECONFIG), "--wait", "180s"]
        if args.node_image:
            create += ["--image", args.node_image]
        run(*create)
    else:
        run("kind", "export", "kubeconfig", "--name", CLUSTER, "--kubeconfig", str(KUBECONFIG))
    kube("get", "nodes")
    # Use one specifically selected Istio chart version if requested.
    version = ["--version", args.istio_version] if args.istio_version else []
    run("helm", "repo", "add", "istio", "https://istio-release.storage.googleapis.com/charts", "--force-update")
    run("helm", "repo", "update")
    for release, chart, extra in [
        ("istio-base", "istio/base", []),
        ("istiod", "istio/istiod", ["--set", "profile=ambient"]),
        ("istio-cni", "istio/cni", ["--set", "profile=ambient"]),
        ("ztunnel", "istio/ztunnel", []),
    ]:
        helm("upgrade", "--install", release, chart, "-n", "istio-system", "--create-namespace",
             "--wait", "--timeout", "5m", *version, *extra)

    for component, directory in [("demo", "application"), ("analyst", "ai-security")]:
        image = f"cloud-native-secure-{component}:local"
        run("docker", "build", "-t", image, directory)
        run("kind", "load", "docker-image", image, "--name", CLUSTER)

    kube("apply", "-f", "kubernetes/lab/namespaces.yaml")
    kube("apply", "-f", "kubernetes/lab/prometheus-rbac.yaml")
    kube("apply", "-f", "prometheus-config.yaml", "-f", "prometheus.yaml")
    kube("apply", "-k", "kubernetes/base")
    kube("apply", "-f", "ai-security/deployment.yaml", "-f", "ai-security/service.yaml")
    for namespace, name in [
        ("cns-demo", "security-demo-api"),
        ("cns-demo", "security-test-client"),
        ("cns-demo", "unauthorized-test-client"),
        ("ai-security", "ai-security-analyst"),
        ("monitoring", "prometheus"),
    ]:
        kube("-n", namespace, "rollout", "restart", f"deployment/{name}")
        kube("-n", namespace, "rollout", "status", f"deployment/{name}", "--timeout=300s")

    if args.with_grafana:
        kube("apply", "-f", "kubernetes/lab/grafana.yaml")
        kube("-n", "monitoring", "rollout", "status", "deployment/grafana", "--timeout=300s")
    if args.with_ollama:
        kube("apply", "-f", "kubernetes/lab/ollama.yaml")
        kube("-n", "ai-security", "rollout", "status", "deployment/ollama", "--timeout=600s")
        kube("-n", "ai-security", "exec", "deployment/ollama", "--", "ollama", "pull", "qwen2.5:3b")
    if args.gitops:
        run("helm", "repo", "add", "argo", "https://argoproj.github.io/argo-helm", "--force-update")
        run("helm", "repo", "update")
        helm("upgrade", "--install", "argocd", "argo/argo-cd", "-n", "argocd", "--create-namespace",
             "--wait", "--timeout", "10m")
        kube("apply", "-f", "argocd/application.yaml")

    print("\nLab deployment requested successfully. Run python scripts/lab.py verify, then python scripts/lab.py ui.")


def verify(_args):
    require("kubectl")
    kube("get", "pods", "-A")
    for client in ("security-test-client", "unauthorized-test-client"):
        kube("-n", "cns-demo", "rollout", "status", f"deployment/{client}", "--timeout=180s")
    target = "http://security-demo-api:8080/"
    allowed = kube("-n", "cns-demo", "exec", "deployment/security-test-client",
                   "--", "curl", "--fail", "--silent", "--show-error", "--max-time", "10", target)
    if allowed.returncode:
        raise SystemExit("Expected authorized client to reach protected API.")
    denied = kube("-n", "cns-demo", "exec", "deployment/unauthorized-test-client",
                  "--", "curl", "--fail", "--silent", "--show-error", "--max-time", "10", target,
                  check=False)
    if denied.returncode == 0:
        raise SystemExit("Unexpected success from unauthorized client. Review mesh enrollment and policy.")
    print("Authorized request succeeded; unauthorized request failed. Confirm policy denial using ztunnel telemetry (failure alone is not proof).")
    print("Wait for a Prometheus scrape, then inspect Live cluster mode in the dashboard.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    start = sub.add_parser("up")
    start.add_argument("--node-image", help="A Kind node image compatible with your selected Istio charts")
    start.add_argument("--istio-version", help="An exact matching Istio chart version")
    start.add_argument("--with-ollama", action="store_true", help="Deploy Ollama and download Qwen (several GB)")
    start.add_argument("--with-grafana", action="store_true", help="Deploy local viewer-only Grafana")
    start.add_argument("--gitops", action="store_true", help="Install Argo CD and create a manual-sync application")
    sub.add_parser("verify")
    sub.add_parser("status")
    sub.add_parser("ui")
    delete = sub.add_parser("down")
    delete.add_argument("--confirm", action="store_true", help="Delete only the dedicated Kind cluster")
    args = parser.parse_args()
    try:
        if args.command == "up":
            up(args)
        elif args.command == "verify":
            verify(args)
        elif args.command == "ui":
            require("kubectl")
            kube("-n", "ai-security", "port-forward", "--address", "127.0.0.1", "svc/ai-security-analyst", "8001:8001")
        elif args.command == "status":
            require("kubectl")
            kube("get", "pods,svc", "-A")
        elif args.command == "down":
            if not args.confirm:
                raise SystemExit("Cluster deletion is destructive. Rerun down --confirm.")
            require("kind")
            run("kind", "delete", "cluster", "--name", CLUSTER, "--kubeconfig", str(KUBECONFIG))
            KUBECONFIG.unlink(missing_ok=True)
    except subprocess.CalledProcessError as exc:
        print(f"Command failed ({exc.returncode}): {exc.cmd}", file=sys.stderr)
        raise SystemExit(exc.returncode)


if __name__ == "__main__":
    main()
