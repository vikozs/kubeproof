package analyze

import (
	"testing"

	"github.com/vikozs/kubeproof/internal/kubeversion"
	"github.com/vikozs/kubeproof/internal/model"
)

func TestDetectsWorkloadAndAPIRisks(t *testing.T) {
	resource := model.Resource{
		APIVersion: "extensions/v1beta1",
		Kind:       "Deployment",
		Name:       "legacy",
		Source:     model.Source{Path: "legacy.yaml", Document: 1},
		Object: map[string]any{
			"spec": map[string]any{
				"template": map[string]any{
					"spec": map[string]any{
						"hostPID": true,
						"containers": []any{
							map[string]any{
								"name":  "app",
								"image": "example/app:latest",
								"securityContext": map[string]any{
									"privileged": true,
								},
							},
						},
					},
				},
			},
		},
	}
	findings := Resources([]model.Resource{resource}, kubeversion.MustParse("1.30"))
	assertRule(t, findings, "api.removed")
	assertRule(t, findings, "container.latest-tag")
	assertRule(t, findings, "container.privileged")
	assertRule(t, findings, "pod.host-namespace")
	assertRule(t, findings, "container.resources-requests")
	assertRule(t, findings, "container.probes")
}

func TestDetectsBroadRBAC(t *testing.T) {
	resource := model.Resource{
		APIVersion: "rbac.authorization.k8s.io/v1",
		Kind:       "ClusterRole",
		Name:       "too-broad",
		Source:     model.Source{Path: "rbac.yaml", Document: 1},
		Object: map[string]any{
			"rules": []any{
				map[string]any{
					"apiGroups": []any{"*"},
					"resources": []any{"*"},
					"verbs":     []any{"*"},
				},
			},
		},
	}
	findings := Resources([]model.Resource{resource}, kubeversion.MustParse("1.30"))
	assertRule(t, findings, "rbac.wildcard")
	if findings[0].Severity != model.SeverityCritical {
		t.Fatalf("expected critical wildcard finding, got %s", findings[0].Severity)
	}
}

func TestDetectsCRDConfiguration(t *testing.T) {
	resource := model.Resource{
		APIVersion: "apiextensions.k8s.io/v1",
		Kind:       "CustomResourceDefinition",
		Name:       "widgets.example.io",
		Source:     model.Source{Path: "crd.yaml", Document: 1},
		Object: map[string]any{
			"spec": map[string]any{
				"group": "example.io",
				"scope": "Namespaced",
				"names": map[string]any{"kind": "Widget", "plural": "widgets"},
				"versions": []any{
					map[string]any{"name": "v1", "served": true, "storage": false},
				},
			},
		},
	}
	findings := Resources([]model.Resource{resource}, kubeversion.MustParse("1.30"))
	assertRule(t, findings, "crd.schema")
	assertRule(t, findings, "crd.storage-version")
}

func TestDetectsCommonRemovedAPIs(t *testing.T) {
	tests := []model.Resource{
		{
			APIVersion: "rbac.authorization.k8s.io/v1beta1",
			Kind:       "ClusterRole",
			Name:       "legacy-role",
			Source:     model.Source{Path: "rbac.yaml", Document: 1},
			Object:     map[string]any{},
		},
		{
			APIVersion: "autoscaling/v2beta2",
			Kind:       "HorizontalPodAutoscaler",
			Name:       "legacy-hpa",
			Source:     model.Source{Path: "hpa.yaml", Document: 1},
			Object:     map[string]any{},
		},
	}
	for _, resource := range tests {
		findings := Resources([]model.Resource{resource}, kubeversion.MustParse("1.30"))
		assertRule(t, findings, "api.removed")
	}
}

func assertRule(t *testing.T, findings []model.Finding, ruleID string) {
	t.Helper()
	for _, finding := range findings {
		if finding.RuleID == ruleID {
			return
		}
	}
	t.Fatalf("expected rule %q in findings: %#v", ruleID, findings)
}
