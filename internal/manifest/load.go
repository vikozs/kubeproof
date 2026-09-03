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
	Files     []string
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
		err = filepath.WalkDir(input, func(path string, entry fs.DirEntry, walkErr error) error {
			if walkErr != nil {
				return walkErr
			}
			if entry.Type()&os.ModeSymlink != 0 {
				if entry.IsDir() {
					return filepath.SkipDir
				}
				return nil
			}
			if !entry.IsDir() && isYAML(path) {
				files = append(files, path)
			}
			return nil
		})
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

		fileResult, loadErr := loadFile(path, displayPath)
		if loadErr != nil {
			return Result{}, loadErr
		}
		result.Documents += fileResult.Documents
		result.Resources = append(result.Resources, fileResult.Resources...)
	}
	return result, nil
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
		if kind, _ := object["kind"].(string); kind == "List" {
			items, ok := object["items"].([]any)
			if !ok {
				return Result{}, fmt.Errorf("manifest %s document %d: List items must be an array", displayPath, document)
			}
			for index, value := range items {
				item, ok := value.(map[string]any)
				if !ok {
					return Result{}, fmt.Errorf("manifest %s document %d item %d must be a mapping", displayPath, document, index+1)
				}
				itemSource := source
				itemSource.Item = index + 1
				result.Resources = append(result.Resources, resourceFrom(item, itemSource))
			}
			continue
		}
		result.Resources = append(result.Resources, resourceFrom(object, source))
	}
	return result, nil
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
		resource.Namespace = stringValue(metadata, "namespace")
	}
	return resource
}

func stringValue(object map[string]any, key string) string {
	value, _ := object[key].(string)
	return value
}
