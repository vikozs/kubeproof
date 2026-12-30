package manifest

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/vikozs/kubeproof/internal/model"
	"gopkg.in/yaml.v3"
)

type Result struct {
	// Files are shown in reports, Paths are where those files are on disk.
	Files     []string
	Paths     []string
	Documents int
	Resources []model.Resource
}

func Load(input string) (Result, error) {
	info, err := os.Stat(input)
	if err != nil {
		return Result{}, fmt.Errorf("access scan path %q: %w", input, err)
	}

	var files []string
	root := input
	if !info.IsDir() {
		if !isYAML(input) {
			return Result{}, fmt.Errorf("scan path %q is not a .yaml or .yml file", input)
		}
		files = []string{input}
		root = filepath.Dir(input)
	} else {
		// WalkDir does not enter a root that is itself a symbolic link.
		if root, err = filepath.EvalSymlinks(input); err != nil {
			return Result{}, fmt.Errorf("access scan path %q: %w", input, err)
		}
		var links []string
		err = filepath.WalkDir(root, func(path string, entry fs.DirEntry, walkErr error) error {
			if walkErr != nil {
				return walkErr
			}
			if entry.Type()&os.ModeSymlink != 0 {
				if isYAML(path) {
					links = append(links, path)
				}
				return nil
			}
			if entry.Type().IsRegular() && isYAML(path) {
				files = append(files, path)
			}
			return nil
		})
		if err == nil {
			files, err = addLinks(files, links)
		}
		if err != nil {
			return Result{}, fmt.Errorf("walk scan path %q: %w", input, err)
		}
	}

	sort.Strings(files)
	if len(files) == 0 {
		return Result{}, fmt.Errorf("no Kubernetes manifest files found under %q", input)
	}

	result := Result{}
	for _, path := range files {
		relative, relErr := filepath.Rel(root, path)
		if relErr != nil {
			return Result{}, fmt.Errorf("resolve manifest path %q: %w", path, relErr)
		}
		displayPath := filepath.ToSlash(relative)
		result.Files = append(result.Files, displayPath)
		result.Paths = append(result.Paths, path)

		fileResult, loadErr := loadFile(path, displayPath)
		if loadErr != nil {
			return Result{}, loadErr
		}
		result.Documents += fileResult.Documents
		result.Resources = append(result.Resources, fileResult.Resources...)
	}
	return result, nil
}

// addLinks adds the symbolic links that lead to files not scanned already.
// Links to directories are not followed, so a loop is not possible.
func addLinks(files, links []string) ([]string, error) {
	seen := make(map[string]bool, len(files))
	for _, path := range files {
		seen[path] = true
	}
	for _, link := range links {
		target, err := filepath.EvalSymlinks(link)
		if err != nil {
			return nil, err
		}
		info, err := os.Stat(target)
		if err != nil {
			return nil, err
		}
		if info.Mode().IsRegular() && !seen[target] {
			seen[target] = true
			files = append(files, link)
		}
	}
	return files, nil
}

func isYAML(path string) bool {
	extension := strings.ToLower(filepath.Ext(path))
	return extension == ".yaml" || extension == ".yml"
}

func loadFile(path, displayPath string) (Result, error) {
	file, err := os.Open(path)
	if err != nil {
		return Result{}, fmt.Errorf("open manifest %q: %w", displayPath, err)
	}
	defer file.Close()

	decoder := yaml.NewDecoder(file)
	result := Result{}
	document := 0
	for {
		var node yaml.Node
		err = decoder.Decode(&node)
		if errors.Is(err, io.EOF) {
			break
		}
		document++
		if err != nil {
			return Result{}, fmt.Errorf("parse manifest %s document %d: %w", displayPath, document, err)
		}
		if isEmptyDocument(&node) {
			continue
		}
		result.Documents++

		var object map[string]any
		if err = node.Decode(&object); err != nil {
			return Result{}, fmt.Errorf("decode manifest %s document %d: %w", displayPath, document, err)
		}
		if object == nil {
			return Result{}, fmt.Errorf("manifest %s document %d must contain a YAML mapping", displayPath, document)
		}

		source := model.Source{Path: displayPath, Document: document}
		if !isList(object) {
			result.Resources = append(result.Resources, resourceFrom(object, source))
			continue
		}
		resources, err := expandList(object, source, 0)
		if err != nil {
			return Result{}, fmt.Errorf("manifest %s document %d%w", displayPath, document, err)
		}
		result.Resources = append(result.Resources, resources...)
	}
	return result, nil
}

// isList recognizes List and typed lists such as ClusterRoleList. Lists have
// no name of their own, unlike a custom resource whose kind ends in List.
func isList(object map[string]any) bool {
	kind := stringValue(object, "kind")
	if kind == "List" {
		return true
	}
	if !strings.HasSuffix(kind, "List") || resourceFrom(object, model.Source{}).Name != "" {
		return false
	}
	_, ok := object["items"].([]any)
	return ok
}

// expandList returns the resources in a list and in the lists inside it. Items
// are counted across the document, starting after offset.
func expandList(object map[string]any, source model.Source, offset int) ([]model.Resource, error) {
	items, ok := object["items"].([]any)
	if !ok && object["items"] != nil {
		return nil, errors.New(": List items must be an array")
	}
	kind := strings.TrimSuffix(stringValue(object, "kind"), "List")
	var resources []model.Resource
	for _, value := range items {
		position := offset + len(resources) + 1
		item, ok := value.(map[string]any)
		if !ok {
			return nil, fmt.Errorf(" item %d must be a mapping", position)
		}
		if isList(item) {
			nested, err := expandList(item, source, offset+len(resources))
			if err != nil {
				return nil, err
			}
			resources = append(resources, nested...)
			continue
		}
		source.Item = position
		resource := resourceFrom(item, source)
		if kind != "" {
			// Items of a typed list may leave out what the list says.
			if resource.Kind == "" {
				resource.Kind = kind
			}
			if resource.APIVersion == "" {
				resource.APIVersion = stringValue(object, "apiVersion")
			}
		}
		resources = append(resources, resource)
	}
	return resources, nil
}

func isEmptyDocument(node *yaml.Node) bool {
	if len(node.Content) == 0 {
		return true
	}
	content := node.Content[0]
	return content.Kind == yaml.ScalarNode && (content.Tag == "!!null" || strings.TrimSpace(content.Value) == "")
}

func resourceFrom(object map[string]any, source model.Source) model.Resource {
	resource := model.Resource{
		APIVersion: stringValue(object, "apiVersion"),
		Kind:       stringValue(object, "kind"),
		Source:     source,
		Object:     object,
	}
	if metadata, ok := object["metadata"].(map[string]any); ok {
		resource.Name = stringValue(metadata, "name")
		resource.GenerateName = stringValue(metadata, "generateName")
		resource.Namespace = stringValue(metadata, "namespace")
	}
	return resource
}

func stringValue(object map[string]any, key string) string {
	value, _ := object[key].(string)
	return value
}
