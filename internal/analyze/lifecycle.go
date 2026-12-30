package analyze

import "github.com/vikozs/kubeproof/internal/kubeversion"

type replacement struct {
	Name  string
	Since kubeversion.Version
}

type apiRisk struct {
	APIVersion   string
	Kind         string
	DeprecatedIn kubeversion.Version
	RemovedIn    kubeversion.Version
	// Replacements lists the preferred replacement first. Older ones follow
	// when the preferred one is not served by every affected release.
	Replacements []replacement
}

// apiRisks covers the removals in the Deprecated API Migration Guide,
// https://kubernetes.io/docs/reference/using-api/deprecation-guide/, for
// releases 1.16 to 1.32. Reviews that are never stored in manifests
// (TokenReview, SubjectAccessReview and their siblings) are left out.
var apiRisks = lifecycle()

func lifecycle() []apiRisk {
	var risks []apiRisk
	add := func(apiVersion, deprecated, removed string, replacements []replacement, kinds ...string) {
		for _, kind := range kinds {
			risks = append(risks, apiRisk{apiVersion, kind,
				kubeversion.MustParse(deprecated), kubeversion.MustParse(removed), replacements})
		}
	}
	since := func(name, version string) replacement {
		return replacement{name, kubeversion.MustParse(version)}
	}
	only := func(name, version string) []replacement {
		return []replacement{since(name, version)}
	}
	const podSecurity = "Pod Security Admission or a policy engine"

	add("extensions/v1beta1", "1.9", "1.16", only("apps/v1", "1.9"), "Deployment", "DaemonSet", "ReplicaSet")
	add("extensions/v1beta1", "1.9", "1.16", only("networking.k8s.io/v1", "1.8"), "NetworkPolicy")
	add("extensions/v1beta1", "1.10", "1.16", []replacement{since(podSecurity, "1.23"), since("policy/v1beta1", "1.10")}, "PodSecurityPolicy")
	add("apps/v1beta1", "1.9", "1.16", only("apps/v1", "1.9"), "Deployment", "StatefulSet")
	add("apps/v1beta2", "1.9", "1.16", only("apps/v1", "1.9"), "Deployment", "DaemonSet", "ReplicaSet", "StatefulSet")

	add("extensions/v1beta1", "1.14", "1.22", []replacement{since("networking.k8s.io/v1", "1.19"), since("networking.k8s.io/v1beta1", "1.14")}, "Ingress")
	add("networking.k8s.io/v1beta1", "1.19", "1.22", only("networking.k8s.io/v1", "1.19"), "Ingress", "IngressClass")
	add("admissionregistration.k8s.io/v1beta1", "1.16", "1.22", only("admissionregistration.k8s.io/v1", "1.16"), "MutatingWebhookConfiguration", "ValidatingWebhookConfiguration")
	add("apiextensions.k8s.io/v1beta1", "1.16", "1.22", only("apiextensions.k8s.io/v1", "1.16"), "CustomResourceDefinition")
	add("apiregistration.k8s.io/v1beta1", "1.19", "1.22", only("apiregistration.k8s.io/v1", "1.10"), "APIService")
	add("certificates.k8s.io/v1beta1", "1.19", "1.22", only("certificates.k8s.io/v1", "1.19"), "CertificateSigningRequest")
	add("coordination.k8s.io/v1beta1", "1.19", "1.22", only("coordination.k8s.io/v1", "1.14"), "Lease")
	add("rbac.authorization.k8s.io/v1beta1", "1.17", "1.22", only("rbac.authorization.k8s.io/v1", "1.8"), "Role", "RoleBinding", "ClusterRole", "ClusterRoleBinding")
	add("scheduling.k8s.io/v1beta1", "1.14", "1.22", only("scheduling.k8s.io/v1", "1.14"), "PriorityClass")
	add("storage.k8s.io/v1beta1", "1.19", "1.22", only("storage.k8s.io/v1", "1.18"), "CSIDriver")
	add("storage.k8s.io/v1beta1", "1.17", "1.22", only("storage.k8s.io/v1", "1.17"), "CSINode")
	add("storage.k8s.io/v1beta1", "1.19", "1.22", only("storage.k8s.io/v1", "1.13"), "StorageClass", "VolumeAttachment")

	add("batch/v1beta1", "1.21", "1.25", only("batch/v1", "1.21"), "CronJob")
	add("discovery.k8s.io/v1beta1", "1.21", "1.25", only("discovery.k8s.io/v1", "1.21"), "EndpointSlice")
	add("events.k8s.io/v1beta1", "1.19", "1.25", only("events.k8s.io/v1", "1.19"), "Event")
	add("autoscaling/v2beta1", "1.23", "1.25", only("autoscaling/v2", "1.23"), "HorizontalPodAutoscaler")
	add("policy/v1beta1", "1.21", "1.25", only("policy/v1", "1.21"), "PodDisruptionBudget")
	add("policy/v1beta1", "1.21", "1.25", only(podSecurity, "1.21"), "PodSecurityPolicy")
	add("node.k8s.io/v1beta1", "1.20", "1.25", only("node.k8s.io/v1", "1.20"), "RuntimeClass")

	add("autoscaling/v2beta2", "1.23", "1.26", only("autoscaling/v2", "1.23"), "HorizontalPodAutoscaler")
	flowV1 := since("flowcontrol.apiserver.k8s.io/v1", "1.29")
	flowV1beta3 := since("flowcontrol.apiserver.k8s.io/v1beta3", "1.26")
	flowV1beta2 := since("flowcontrol.apiserver.k8s.io/v1beta2", "1.23")
	flow := []string{"FlowSchema", "PriorityLevelConfiguration"}
	add("flowcontrol.apiserver.k8s.io/v1beta1", "1.23", "1.26", []replacement{flowV1, flowV1beta3, flowV1beta2}, flow...)
	add("storage.k8s.io/v1beta1", "1.24", "1.27", only("storage.k8s.io/v1", "1.24"), "CSIStorageCapacity")
	add("flowcontrol.apiserver.k8s.io/v1beta2", "1.26", "1.29", []replacement{flowV1, flowV1beta3}, flow...)
	add("flowcontrol.apiserver.k8s.io/v1beta3", "1.29", "1.32", []replacement{flowV1}, flow...)
	return risks
}

// replacementFor names the best replacement the target release serves.
func (risk apiRisk) replacementFor(target kubeversion.Version) string {
	for _, candidate := range risk.Replacements {
		if target.AtLeast(candidate.Since) {
			return candidate.Name
		}
	}
	return risk.Replacements[0].Name
}
