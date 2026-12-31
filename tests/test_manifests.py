from pathlib import Path
import yaml

ROOT = Path(__file__).resolve().parents[1]


def docs(path):
    return list(yaml.safe_load_all((ROOT / path).read_text()))


def test_gitops_points_to_destination():
    source = docs("argocd/application.yaml")[0]["spec"]["source"]
    assert source["repoURL"] == "https://github.com/pkiran1004/Cloud-Native-Secure.git"
    assert source["targetRevision"] == "main"
    assert (ROOT / source["path"] / "kustomization.yaml").is_file()


def test_all_lab_manifests_parse():
    paths = [*ROOT.glob("prometheus*.yaml"), *ROOT.glob("kubernetes/**/*.yaml"),
             *ROOT.glob("ai-security/*.yaml"), *ROOT.glob("argocd/*.yaml")]
    for path in paths:
        assert all(isinstance(d, dict) and d.get("kind") and d.get("apiVersion")
                   for d in yaml.safe_load_all(path.read_text())), path


def test_deployment_has_hardening():
    for path in [*ROOT.glob("kubernetes/**/*.yaml"), *ROOT.glob("ai-security/*.yaml"),
                 ROOT / "prometheus.yaml"]:
        for d in yaml.safe_load_all(path.read_text()):
            if d["kind"] != "Deployment":
                continue
            pod = d["spec"]["template"]["spec"]
            assert pod["securityContext"]["seccompProfile"]["type"] == "RuntimeDefault"
            for c in pod["containers"]:
                s = c["securityContext"]
                assert s["runAsNonRoot"] is True
                assert s["readOnlyRootFilesystem"] is True
                assert s["allowPrivilegeEscalation"] is False
                assert "ALL" in s["capabilities"]["drop"]
                assert c["resources"]["limits"] and c["resources"]["requests"]


def test_registry_images_not_upstream():
    for path in ("kubernetes/base/deployment.yaml", "ai-security/deployment.yaml"):
        image = docs(path)[0]["spec"]["template"]["spec"]["containers"][0]["image"]
        assert image.startswith("cloud-native-secure-")
