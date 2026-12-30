package analyze

import (
	"fmt"
	"sort"
	"strings"

	"github.com/vikozs/kubeproof/internal/kubeversion"
	"github.com/vikozs/kubeproof/internal/model"
)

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
	if resource.Name == "" && resource.GenerateName == "" {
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
				fmt.Sprintf("Migrate this resource to %s before upgrading.", risk.replacementFor(target)))}
		}
		if target.AtLeast(risk.DeprecatedIn) {
			return []model.Finding{finding(resource, "api.deprecated", model.SeverityMedium,
				fmt.Sprintf("%s %s is deprecated for target Kubernetes %s.", resource.APIVersion, resource.Kind, target.String()),
				fmt.Sprintf("Migrate this resource to %s.", risk.replacementFor(target)))}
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
		if value, _ := boolValue(template.spec, field); value {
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

	if containers, ok := sliceValue(template.spec, "containers"); !ok || len(containers) == 0 {
		findings = append(findings, finding(resource, "workload.containers", model.SeverityHigh,
			"Workload has no containers.", "Add at least one entry under spec.containers."))
	}
	for _, group := range []struct{ field, label string }{
		{"initContainers", "Init container"},
		{"containers", "Container"},
		{"ephemeralContainers", "Ephemeral container"},
	} {
		containers, _ := sliceValue(template.spec, group.field)
		for index, containerValue := range containers {
			container, ok := containerValue.(map[string]any)
			if !ok {
				findings = append(findings, finding(resource, "workload.container-shape", model.SeverityHigh,
					fmt.Sprintf("%s entry %d is not a mapping.", group.label, index+1), "Define each container as a mapping with name and image."))
				continue
			}
			// Kubernetes accepts no resources on ephemeral containers, and
			// probes only on init containers that keep running as sidecars.
			scope := containerScope{label: group.label, resources: group.field != "ephemeralContainers"}
			switch group.field {
			case "containers":
				scope.probes = longRunning
			case "initContainers":
				scope.probes = longRunning && stringValue(container, "restartPolicy") == "Always"
			}
			findings = append(findings, containerChecks(resource, container, index, scope)...)
		}
	}
	return findings
}

// apiGroup returns the group part of an apiVersion; the core group is "core".
func apiGroup(apiVersion string) string {
	if group, _, found := strings.Cut(apiVersion, "/"); found {
		return group
	}
	return "core"
}

// inGroup reports whether a resource belongs to one of the groups. Kinds are
// only unique within a group. A resource without apiVersion is reported as
// such and otherwise checked as the built-in kind.
func inGroup(resource model.Resource, groups ...string) bool {
	return resource.APIVersion == "" || containsString(groups, apiGroup(resource.APIVersion))
}

var workloadGroups = map[string][]string{
	"Pod":                   {"core"},
	"ReplicationController": {"core"},
	"Deployment":            {"apps", "extensions"},
	"StatefulSet":           {"apps"},
	"DaemonSet":             {"apps", "extensions"},
	"ReplicaSet":            {"apps", "extensions"},
	"DeploymentConfig":      {"apps.openshift.io", "core"},
	"Job":                   {"batch"},
	"CronJob":               {"batch"},
}

func podSpec(resource model.Resource) (podTemplate, bool, bool) {
	if !inGroup(resource, workloadGroups[resource.Kind]...) {
		return podTemplate{}, false, false
	}
	spec, _ := mapValue(resource.Object, "spec")
	switch resource.Kind {
	case "Pod":
		return podTemplate{spec: spec}, false, true
	case "Deployment", "StatefulSet", "DaemonSet", "ReplicaSet", "ReplicationController", "DeploymentConfig":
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
	case "Deployment", "StatefulSet", "DaemonSet", "ReplicaSet", "ReplicationController":
	default:
		return nil
	}
	spec, _ := mapValue(resource.Object, "spec")
	if selector, ok := mapValue(spec, "selector"); (!ok || len(selector) == 0) && resource.Kind != "ReplicationController" {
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

// containerScope says which checks apply to a kind of container.
type containerScope struct {
	label     string
	resources bool
	probes    bool
}

func containerChecks(resource model.Resource, container map[string]any, index int, scope containerScope) []model.Finding {
	name := stringValue(container, "name")
	displayName := name
	if displayName == "" {
		displayName = fmt.Sprintf("#%d", index+1)
	}
	var findings []model.Finding
	if name == "" {
		findings = append(findings, finding(resource, "container.name", model.SeverityHigh,
			fmt.Sprintf("%s %d is missing name.", scope.label, index+1), "Set a unique container name."))
	}
	image := stringValue(container, "image")
	if image == "" {
		findings = append(findings, finding(resource, "container.image", model.SeverityHigh,
			fmt.Sprintf("%s %s is missing image.", scope.label, displayName), "Set an explicit container image reference."))
	} else if usesLatestTag(image) {
		findings = append(findings, finding(resource, "container.latest-tag", model.SeverityMedium,
			fmt.Sprintf("%s %s uses a mutable image reference %q.", scope.label, displayName, image),
			"Pin the image to an immutable digest or a non-latest version tag."))
	}

	resources, _ := mapValue(container, "resources")
	for _, section := range []string{"requests", "limits"} {
		if !scope.resources {
			break
		}
		values, _ := mapValue(resources, section)
		var missing []string
		for _, resourceName := range []string{"cpu", "memory"} {
			if value, exists := values[resourceName]; !exists || value == nil || fmt.Sprint(value) == "" {
				missing = append(missing, resourceName)
			}
		}
		if len(missing) > 0 {
			severity := model.SeverityLow
			if len(missing) == 2 {
				severity = model.SeverityMedium
			}
			findings = append(findings, finding(resource, "container.resources-"+section, severity,
				fmt.Sprintf("%s %s is missing %s %s.", scope.label, displayName, section, strings.Join(missing, " and ")),
				fmt.Sprintf("Set explicit %s for CPU and memory based on measured workload needs.", section)))
		}
	}

	if scope.probes {
		var missing []string
		if _, ok := mapValue(container, "readinessProbe"); !ok {
			missing = append(missing, "readiness")
		}
		if _, ok := mapValue(container, "livenessProbe"); !ok {
			missing = append(missing, "liveness")
		}
		if len(missing) > 0 {
			findings = append(findings, finding(resource, "container.probes", model.SeverityLow,
				fmt.Sprintf("%s %s is missing %s probes.", scope.label, displayName, strings.Join(missing, " and ")),
				"Add probes that reflect application startup, readiness, and health behavior."))
		}
	}

	securityContext, _ := mapValue(container, "securityContext")
	if privileged, _ := boolValue(securityContext, "privileged"); privileged {
		findings = append(findings, finding(resource, "container.privileged", model.SeverityCritical,
			fmt.Sprintf("%s %s runs privileged.", scope.label, displayName),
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
	if (resource.Kind != "Role" && resource.Kind != "ClusterRole") ||
		!inGroup(resource, "rbac.authorization.k8s.io", "authorization.openshift.io") {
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
			if text, _ := value.(string); text == "*" || (field == "nonResourceURLs" && text == "/*") {
				matches = append(matches, field)
				break
			}
		}
	}
	sort.Strings(matches)
	return matches
}

func crd(resource model.Resource) []model.Finding {
	if resource.Kind != "CustomResourceDefinition" || !inGroup(resource, "apiextensions.k8s.io") {
		return nil
	}
	// v1beta1 defaults the scope, accepts a single spec.version, and accepts
	// one schema for all versions in spec.validation. v1 has none of that.
	legacy := resource.APIVersion == "apiextensions.k8s.io/v1beta1"
	spec, _ := mapValue(resource.Object, "spec")
	var findings []model.Finding
	for _, field := range []string{"group", "scope"} {
		if stringValue(spec, field) == "" && !(legacy && field == "scope") {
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
	if name := stringValue(spec, "version"); legacy && len(versions) == 0 && name != "" {
		versions, ok = []any{map[string]any{"name": name, "served": true, "storage": true}}, true
	}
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
		served, servedSet := boolValue(version, "served")
		if !servedSet {
			findings = append(findings, finding(resource, "crd.served", model.SeverityHigh,
				fmt.Sprintf("CRD version %s does not set served.", versionName), "Set served explicitly for every CRD version."))
		}
		if storage, _ := boolValue(version, "storage"); storage {
			storageVersions++
		}
		if served || !servedSet {
			schema, schemaOK := mapValue(version, "schema")
			openAPI, openAPIOK := mapValue(schema, "openAPIV3Schema")
			severity := model.SeverityHigh
			if legacy {
				// Optional in v1beta1, required once the CRD moves to v1.
				severity = model.SeverityMedium
				if !openAPIOK {
					schema, schemaOK = mapValue(spec, "validation")
					openAPI, openAPIOK = mapValue(schema, "openAPIV3Schema")
				}
			}
			if !schemaOK || !openAPIOK {
				findings = append(findings, finding(resource, "crd.schema", severity,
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

// boolValue reads a boolean the way kubectl does. It follows YAML 1.1, where
// yes and on are booleans too; the YAML 1.2 decoder returns those as strings.
func boolValue(object map[string]any, key string) (value, ok bool) {
	switch typed := object[key].(type) {
	case bool:
		return typed, true
	case string:
		switch strings.ToLower(typed) {
		case "y", "yes", "on", "true":
			return true, true
		case "n", "no", "off", "false":
			return false, true
		}
	}
	return false, false
}

func containsString(values []string, expected string) bool {
	for _, value := range values {
		if value == expected {
			return true
		}
	}
	return false
}
