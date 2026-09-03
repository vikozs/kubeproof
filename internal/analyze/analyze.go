package analyze

import (
	"fmt"
	"sort"
	"strings"

	"github.com/vikozs/kubeproof/internal/kubeversion"
	"github.com/vikozs/kubeproof/internal/model"
)

type apiRisk struct {
	APIVersion   string
	Kind         string
	DeprecatedIn kubeversion.Version
	RemovedIn    kubeversion.Version
	Replacement  string
}

var apiRisks = []apiRisk{
	{"extensions/v1beta1", "Deployment", kubeversion.MustParse("1.9"), kubeversion.MustParse("1.16"), "apps/v1"},
	{"extensions/v1beta1", "DaemonSet", kubeversion.MustParse("1.9"), kubeversion.MustParse("1.16"), "apps/v1"},
	{"extensions/v1beta1", "ReplicaSet", kubeversion.MustParse("1.9"), kubeversion.MustParse("1.16"), "apps/v1"},
	{"apps/v1beta1", "Deployment", kubeversion.MustParse("1.9"), kubeversion.MustParse("1.16"), "apps/v1"},
	{"apps/v1beta1", "StatefulSet", kubeversion.MustParse("1.9"), kubeversion.MustParse("1.16"), "apps/v1"},
	{"apps/v1beta2", "Deployment", kubeversion.MustParse("1.9"), kubeversion.MustParse("1.16"), "apps/v1"},
	{"apps/v1beta2", "DaemonSet", kubeversion.MustParse("1.9"), kubeversion.MustParse("1.16"), "apps/v1"},
	{"apps/v1beta2", "ReplicaSet", kubeversion.MustParse("1.9"), kubeversion.MustParse("1.16"), "apps/v1"},
	{"apps/v1beta2", "StatefulSet", kubeversion.MustParse("1.9"), kubeversion.MustParse("1.16"), "apps/v1"},
	{"extensions/v1beta1", "Ingress", kubeversion.MustParse("1.14"), kubeversion.MustParse("1.22"), "networking.k8s.io/v1"},
	{"networking.k8s.io/v1beta1", "Ingress", kubeversion.MustParse("1.19"), kubeversion.MustParse("1.22"), "networking.k8s.io/v1"},
	{"apiextensions.k8s.io/v1beta1", "CustomResourceDefinition", kubeversion.MustParse("1.16"), kubeversion.MustParse("1.22"), "apiextensions.k8s.io/v1"},
	{"rbac.authorization.k8s.io/v1beta1", "Role", kubeversion.MustParse("1.17"), kubeversion.MustParse("1.22"), "rbac.authorization.k8s.io/v1"},
	{"rbac.authorization.k8s.io/v1beta1", "RoleBinding", kubeversion.MustParse("1.17"), kubeversion.MustParse("1.22"), "rbac.authorization.k8s.io/v1"},
	{"rbac.authorization.k8s.io/v1beta1", "ClusterRole", kubeversion.MustParse("1.17"), kubeversion.MustParse("1.22"), "rbac.authorization.k8s.io/v1"},
	{"rbac.authorization.k8s.io/v1beta1", "ClusterRoleBinding", kubeversion.MustParse("1.17"), kubeversion.MustParse("1.22"), "rbac.authorization.k8s.io/v1"},
	{"batch/v1beta1", "CronJob", kubeversion.MustParse("1.21"), kubeversion.MustParse("1.25"), "batch/v1"},
	{"policy/v1beta1", "PodDisruptionBudget", kubeversion.MustParse("1.21"), kubeversion.MustParse("1.25"), "policy/v1"},
	{"policy/v1beta1", "PodSecurityPolicy", kubeversion.MustParse("1.21"), kubeversion.MustParse("1.25"), "Pod Security Admission or a policy engine"},
	{"autoscaling/v2beta1", "HorizontalPodAutoscaler", kubeversion.MustParse("1.23"), kubeversion.MustParse("1.25"), "autoscaling/v2"},
	{"autoscaling/v2beta2", "HorizontalPodAutoscaler", kubeversion.MustParse("1.23"), kubeversion.MustParse("1.26"), "autoscaling/v2"},
	{"flowcontrol.apiserver.k8s.io/v1beta1", "FlowSchema", kubeversion.MustParse("1.23"), kubeversion.MustParse("1.26"), "flowcontrol.apiserver.k8s.io/v1beta2 or newer"},
	{"flowcontrol.apiserver.k8s.io/v1beta1", "PriorityLevelConfiguration", kubeversion.MustParse("1.23"), kubeversion.MustParse("1.26"), "flowcontrol.apiserver.k8s.io/v1beta2 or newer"},
	{"flowcontrol.apiserver.k8s.io/v1beta2", "FlowSchema", kubeversion.MustParse("1.26"), kubeversion.MustParse("1.29"), "flowcontrol.apiserver.k8s.io/v1"},
	{"flowcontrol.apiserver.k8s.io/v1beta2", "PriorityLevelConfiguration", kubeversion.MustParse("1.26"), kubeversion.MustParse("1.29"), "flowcontrol.apiserver.k8s.io/v1"},
}

func Resources(resources []model.Resource, target kubeversion.Version) []model.Finding {
	var findings []model.Finding
	for _, resource := range resources {
		findings = append(findings, requiredMetadata(resource)...)
		findings = append(findings, apiLifecycle(resource, target)...)
		findings = append(findings, workload(resource)...)
		findings = append(findings, rbac(resource)...)
		findings = append(findings, crd(resource)...)
	}
	model.SortFindings(findings)
	return findings
}

func finding(resource model.Resource, ruleID string, severity model.Severity, message, remediation string) model.Finding {
	return model.Finding{
		RuleID:      ruleID,
		Severity:    severity,
		Message:     message,
		Remediation: remediation,
		Resource:    resource.Reference(),
		Source:      resource.Source,
	}
}

func requiredMetadata(resource model.Resource) []model.Finding {
	var findings []model.Finding
	if resource.APIVersion == "" {
		findings = append(findings, finding(resource, "manifest.api-version", model.SeverityHigh,
			"Resource is missing apiVersion.", "Set apiVersion to the API group and version supported by the target cluster."))
	}
	if resource.Kind == "" {
		findings = append(findings, finding(resource, "manifest.kind", model.SeverityHigh,
			"Resource is missing kind.", "Set kind to the Kubernetes resource type."))
	}
	if resource.Name == "" {
		findings = append(findings, finding(resource, "manifest.name", model.SeverityHigh,
			"Resource is missing metadata.name.", "Set a stable metadata.name for the resource."))
	}
	return findings
}

func apiLifecycle(resource model.Resource, target kubeversion.Version) []model.Finding {
	for _, risk := range apiRisks {
		if resource.APIVersion != risk.APIVersion || resource.Kind != risk.Kind {
			continue
		}
		if target.AtLeast(risk.RemovedIn) {
			return []model.Finding{finding(resource, "api.removed", model.SeverityCritical,
				fmt.Sprintf("%s %s is removed in Kubernetes %s and is not served by target %s.", resource.APIVersion, resource.Kind, risk.RemovedIn.String(), target.String()),
				fmt.Sprintf("Migrate this resource to %s before upgrading.", risk.Replacement))}
		}
		if target.AtLeast(risk.DeprecatedIn) {
			return []model.Finding{finding(resource, "api.deprecated", model.SeverityMedium,
				fmt.Sprintf("%s %s is deprecated for target Kubernetes %s.", resource.APIVersion, resource.Kind, target.String()),
				fmt.Sprintf("Migrate this resource to %s.", risk.Replacement))}
		}
	}
	return nil
}

type podTemplate struct {
	spec map[string]any
}

func workload(resource model.Resource) []model.Finding {
	template, longRunning, ok := podSpec(resource)
	if !ok {
		return nil
	}
	if template.spec == nil {
		return []model.Finding{finding(resource, "workload.pod-spec", model.SeverityHigh,
			"Workload is missing its pod spec.", "Add the workload pod template and spec.containers configuration.")}
	}

	var findings []model.Finding
	findings = append(findings, selectorChecks(resource)...)

	var hostNamespaces []string
	for _, field := range []string{"hostNetwork", "hostPID", "hostIPC"} {
		if value, _ := template.spec[field].(bool); value {
			hostNamespaces = append(hostNamespaces, field)
		}
	}
	if len(hostNamespaces) > 0 {
		findings = append(findings, finding(resource, "pod.host-namespace", model.SeverityHigh,
			fmt.Sprintf("Pod joins host namespaces: %s.", strings.Join(hostNamespaces, ", ")),
			"Disable host namespace sharing unless the workload has a documented node-level requirement."))
	}

	if volumes, ok := sliceValue(template.spec, "volumes"); ok {
		for _, volumeValue := range volumes {
			volume, ok := volumeValue.(map[string]any)
			if !ok {
				continue
			}
			if _, ok := mapValue(volume, "hostPath"); ok {
				name := stringValue(volume, "name")
				if name == "" {
					name = "<unnamed>"
				}
				findings = append(findings, finding(resource, "pod.host-path", model.SeverityHigh,
					fmt.Sprintf("Volume %q mounts a hostPath.", name),
					"Replace hostPath with a managed volume, or tightly constrain and document the required host path."))
			}
		}
	}

	containers, containersOK := sliceValue(template.spec, "containers")
	if !containersOK || len(containers) == 0 {
		findings = append(findings, finding(resource, "workload.containers", model.SeverityHigh,
			"Workload has no containers.", "Add at least one entry under spec.containers."))
		return findings
	}
	for index, containerValue := range containers {
		container, ok := containerValue.(map[string]any)
		if !ok {
			findings = append(findings, finding(resource, "workload.container-shape", model.SeverityHigh,
				fmt.Sprintf("Container entry %d is not a mapping.", index+1), "Define each container as a mapping with name and image."))
			continue
		}
		findings = append(findings, containerChecks(resource, container, index, longRunning)...)
	}
	return findings
}

func podSpec(resource model.Resource) (podTemplate, bool, bool) {
	spec, _ := mapValue(resource.Object, "spec")
	switch resource.Kind {
	case "Pod":
		return podTemplate{spec: spec}, false, true
	case "Deployment", "StatefulSet", "DaemonSet", "ReplicaSet", "DeploymentConfig":
		template, _ := mapValue(spec, "template")
		pod, _ := mapValue(template, "spec")
		return podTemplate{spec: pod}, true, true
	case "Job":
		template, _ := mapValue(spec, "template")
		pod, _ := mapValue(template, "spec")
		return podTemplate{spec: pod}, false, true
	case "CronJob":
		jobTemplate, _ := mapValue(spec, "jobTemplate")
		jobSpec, _ := mapValue(jobTemplate, "spec")
		template, _ := mapValue(jobSpec, "template")
		pod, _ := mapValue(template, "spec")
		return podTemplate{spec: pod}, false, true
	default:
		return podTemplate{}, false, false
	}
}

func selectorChecks(resource model.Resource) []model.Finding {
	switch resource.Kind {
	case "Deployment", "StatefulSet", "DaemonSet", "ReplicaSet":
	default:
		return nil
	}
	spec, _ := mapValue(resource.Object, "spec")
	if selector, ok := mapValue(spec, "selector"); !ok || len(selector) == 0 {
		return []model.Finding{finding(resource, "workload.selector", model.SeverityMedium,
			"Controller is missing spec.selector.", "Set an immutable selector that matches the pod template labels.")}
	}
	template, _ := mapValue(spec, "template")
	metadata, _ := mapValue(template, "metadata")
	if labels, ok := mapValue(metadata, "labels"); !ok || len(labels) == 0 {
		return []model.Finding{finding(resource, "workload.template-labels", model.SeverityMedium,
			"Controller pod template has no labels.", "Add pod template labels matching spec.selector.")}
	}
	return nil
}

func containerChecks(resource model.Resource, container map[string]any, index int, longRunning bool) []model.Finding {
	name := stringValue(container, "name")
	displayName := name
	if displayName == "" {
		displayName = fmt.Sprintf("#%d", index+1)
	}
	var findings []model.Finding
	if name == "" {
		findings = append(findings, finding(resource, "container.name", model.SeverityHigh,
			fmt.Sprintf("Container %d is missing name.", index+1), "Set a unique container name."))
	}
	image := stringValue(container, "image")
	if image == "" {
		findings = append(findings, finding(resource, "container.image", model.SeverityHigh,
			fmt.Sprintf("Container %s is missing image.", displayName), "Set an explicit container image reference."))
	} else if usesLatestTag(image) {
		findings = append(findings, finding(resource, "container.latest-tag", model.SeverityMedium,
			fmt.Sprintf("Container %s uses a mutable image reference %q.", displayName, image),
			"Pin the image to an immutable digest or a non-latest version tag."))
	}

	resources, _ := mapValue(container, "resources")
	for _, section := range []string{"requests", "limits"} {
		values, _ := mapValue(resources, section)
		var missing []string
		for _, resourceName := range []string{"cpu", "memory"} {
			if value, exists := values[resourceName]; !exists || fmt.Sprint(value) == "" {
				missing = append(missing, resourceName)
			}
		}
		if len(missing) > 0 {
			severity := model.SeverityLow
			if len(missing) == 2 {
				severity = model.SeverityMedium
			}
			findings = append(findings, finding(resource, "container.resources-"+section, severity,
				fmt.Sprintf("Container %s is missing %s %s.", displayName, section, strings.Join(missing, " and ")),
				fmt.Sprintf("Set explicit %s for CPU and memory based on measured workload needs.", section)))
		}
	}

	if longRunning {
		var missing []string
		if _, ok := mapValue(container, "readinessProbe"); !ok {
			missing = append(missing, "readiness")
		}
		if _, ok := mapValue(container, "livenessProbe"); !ok {
			missing = append(missing, "liveness")
		}
		if len(missing) > 0 {
			findings = append(findings, finding(resource, "container.probes", model.SeverityLow,
				fmt.Sprintf("Container %s is missing %s probes.", displayName, strings.Join(missing, " and ")),
				"Add probes that reflect application startup, readiness, and health behavior."))
		}
	}

	securityContext, _ := mapValue(container, "securityContext")
	if privileged, _ := securityContext["privileged"].(bool); privileged {
		findings = append(findings, finding(resource, "container.privileged", model.SeverityCritical,
			fmt.Sprintf("Container %s runs privileged.", displayName),
			"Remove privileged mode and grant only the specific capabilities the workload requires."))
	}
	return findings
}

func usesLatestTag(image string) bool {
	if strings.Contains(image, "@sha256:") {
		return false
	}
	lastSlash := strings.LastIndex(image, "/")
	lastColon := strings.LastIndex(image, ":")
	if lastColon <= lastSlash {
		return true
	}
	return strings.EqualFold(image[lastColon+1:], "latest")
}

func rbac(resource model.Resource) []model.Finding {
	if resource.Kind != "Role" && resource.Kind != "ClusterRole" {
		return nil
	}
	rules, ok := sliceValue(resource.Object, "rules")
	if !ok {
		return nil
	}
	var findings []model.Finding
	for index, ruleValue := range rules {
		rule, ok := ruleValue.(map[string]any)
		if !ok {
			continue
		}
		wildcards := wildcardFields(rule, "apiGroups", "resources", "verbs", "nonResourceURLs")
		if len(wildcards) == 0 {
			continue
		}
		severity := model.SeverityHigh
		if containsString(wildcards, "verbs") && (containsString(wildcards, "resources") || containsString(wildcards, "nonResourceURLs")) {
			severity = model.SeverityCritical
		}
		findings = append(findings, finding(resource, "rbac.wildcard", severity,
			fmt.Sprintf("RBAC rule %d contains wildcard access in %s.", index+1, strings.Join(wildcards, ", ")),
			"Replace wildcards with the minimum required verbs, API groups, resources, and names."))
	}
	return findings
}

func wildcardFields(rule map[string]any, fields ...string) []string {
	var matches []string
	for _, field := range fields {
		values, ok := sliceValue(rule, field)
		if !ok {
			continue
		}
		for _, value := range values {
			if text, _ := value.(string); text == "*" {
				matches = append(matches, field)
				break
			}
		}
	}
	sort.Strings(matches)
	return matches
}

func crd(resource model.Resource) []model.Finding {
	if resource.Kind != "CustomResourceDefinition" {
		return nil
	}
	spec, _ := mapValue(resource.Object, "spec")
	var findings []model.Finding
	for _, field := range []string{"group", "scope"} {
		if stringValue(spec, field) == "" {
			findings = append(findings, finding(resource, "crd."+field, model.SeverityHigh,
				fmt.Sprintf("CRD is missing spec.%s.", field), fmt.Sprintf("Set spec.%s to a valid CRD value.", field)))
		}
	}
	names, _ := mapValue(spec, "names")
	for _, field := range []string{"kind", "plural"} {
		if stringValue(names, field) == "" {
			findings = append(findings, finding(resource, "crd.names", model.SeverityHigh,
				fmt.Sprintf("CRD is missing spec.names.%s.", field), "Define the CRD kind and plural resource name."))
		}
	}

	versions, ok := sliceValue(spec, "versions")
	if !ok || len(versions) == 0 {
		findings = append(findings, finding(resource, "crd.versions", model.SeverityCritical,
			"CRD has no spec.versions configuration.", "Use apiextensions.k8s.io/v1 and define served, storage, and schema for each version."))
		return findings
	}
	storageVersions := 0
	for index, versionValue := range versions {
		version, ok := versionValue.(map[string]any)
		if !ok {
			findings = append(findings, finding(resource, "crd.version-shape", model.SeverityHigh,
				fmt.Sprintf("CRD version entry %d is not a mapping.", index+1), "Define each CRD version as a mapping."))
			continue
		}
		versionName := stringValue(version, "name")
		if versionName == "" {
			versionName = fmt.Sprintf("#%d", index+1)
		}
		served, servedSet := version["served"].(bool)
		if !servedSet {
			findings = append(findings, finding(resource, "crd.served", model.SeverityHigh,
				fmt.Sprintf("CRD version %s does not set served.", versionName), "Set served explicitly for every CRD version."))
		}
		if storage, _ := version["storage"].(bool); storage {
			storageVersions++
		}
		if served || !servedSet {
			schema, schemaOK := mapValue(version, "schema")
			openAPI, openAPIOK := mapValue(schema, "openAPIV3Schema")
			if !schemaOK || !openAPIOK {
				findings = append(findings, finding(resource, "crd.schema", model.SeverityHigh,
					fmt.Sprintf("Served CRD version %s has no OpenAPI v3 schema.", versionName),
					"Add a structural schema under schema.openAPIV3Schema."))
			} else if stringValue(openAPI, "type") != "object" {
				findings = append(findings, finding(resource, "crd.structural-schema", model.SeverityMedium,
					fmt.Sprintf("CRD version %s schema does not declare type: object.", versionName),
					"Define a structural OpenAPI v3 schema rooted at type: object."))
			}
		}
	}
	if storageVersions != 1 {
		findings = append(findings, finding(resource, "crd.storage-version", model.SeverityCritical,
			fmt.Sprintf("CRD must have exactly one storage version; found %d.", storageVersions),
			"Set storage: true on exactly one version and false on all others."))
	}
	return findings
}

func mapValue(object map[string]any, key string) (map[string]any, bool) {
	if object == nil {
		return nil, false
	}
	value, ok := object[key].(map[string]any)
	return value, ok
}

func sliceValue(object map[string]any, key string) ([]any, bool) {
	if object == nil {
		return nil, false
	}
	value, ok := object[key].([]any)
	return value, ok
}

func stringValue(object map[string]any, key string) string {
	if object == nil {
		return ""
	}
	value, _ := object[key].(string)
	return value
}

func containsString(values []string, expected string) bool {
	for _, value := range values {
		if value == expected {
			return true
		}
	}
	return false
}
