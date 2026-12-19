package gpcard

import (
	"encoding/json"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
)

const (
	module = "github.com/gomaja-labs/go-gp-card"
	uicc   = "github.com/gomaja-labs/go-uicc"
)

// These are the only allowed production edges within the module.
// Test code may use any of the listed packages.
var layers = map[string][]string{
	"internal/cmac":     nil,
	"internal/chain":    nil,
	".":                 nil,
	"keyset":            {"internal/cmac"},
	"registry":          nil,
	"uicccfg":           {"keyset"},
	"cap":               {"keyset"},
	"cmd":               {"internal/chain", "keyset", "registry", "uicccfg"},
	"internal/sm":       {"internal/chain", "keyset"},
	"internal/testutil": nil,
	"scp03":             {"internal/cmac", "internal/sm", "keyset"},
	"scp02":             {"internal/sm", "keyset"},
}

func offlineGo(t *testing.T, args ...string) []byte {
	t.Helper()
	cmd := exec.Command("go", args...)
	cmd.Env = append(os.Environ(), "GOWORK=off", "GOPROXY=off", "CGO_ENABLED=0")
	b, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("go %s: %v\n%s", strings.Join(args, " "), err, b)
	}
	return b
}

func TestModuleDependencies(t *testing.T) {
	type ref struct {
		Path, Version string
		Indirect      bool
	}
	var mod struct {
		Module        ref
		Go            string
		Require       []ref
		Replace       []struct{ Old, New ref }
		Exclude, Tool []json.RawMessage
	}
	if err := json.Unmarshal(offlineGo(t, "mod", "edit", "-json"), &mod); err != nil {
		t.Fatal(err)
	}
	if mod.Module.Path != module || mod.Go != "1.26" || len(mod.Require) != 1 ||
		mod.Require[0].Path != uicc || mod.Require[0].Indirect || len(mod.Exclude)+len(mod.Tool) != 0 {
		t.Fatal("expected a direct go-uicc requirement and Go 1.26")
	}
	if len(mod.Replace) != 0 || mod.Require[0].Version == "v0.0.0" {
		t.Fatal("go-uicc must resolve to a published version without replacements")
	}
	got := strings.Fields(string(offlineGo(t, "list", "-mod=readonly", "-m", "-f", "{{.Path}}", "all")))
	if !slices.Equal(got, []string{module, uicc}) {
		t.Fatalf("unexpected module graph %q", got)
	}
}

func TestPackageLayers(t *testing.T) {
	std := map[string]bool{}
	for name := range strings.FieldsSeq(string(offlineGo(t, "list", "std"))) {
		std[name] = true
	}
	graph := make(map[string][]string)
	// Parse every source variant, including other systems, architectures,
	// build tags and external tests. None may silently add a dependency.
	err := filepath.WalkDir(".", func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		name := d.Name()
		if d.IsDir() {
			if path != "." && (strings.HasPrefix(name, ".") || strings.HasPrefix(name, "_") || name == "testdata" || name == "vendor") {
				return fs.SkipDir
			}
			return nil
		}
		if name == "go.mod" && path != "go.mod" {
			t.Errorf("nested module %s", path)
		}
		if !strings.HasSuffix(name, ".go") || strings.HasPrefix(name, ".") || strings.HasPrefix(name, "_") {
			return nil
		}
		from := filepath.ToSlash(filepath.Dir(path))
		if _, ok := layers[from]; !ok {
			t.Errorf("unclassified package %s", from)
		}
		if _, seen := graph[from]; !seen {
			graph[from] = nil
		}
		file, err := parser.ParseFile(token.NewFileSet(), path, nil, parser.ImportsOnly)
		if err != nil {
			return err
		}
		for _, spec := range file.Imports {
			imp, err := strconv.Unquote(spec.Path.Value)
			if err != nil {
				return err
			}
			if std[imp] || imp == uicc || strings.HasPrefix(imp, uicc+"/") {
				continue
			}
			to, local := strings.CutPrefix(imp, module+"/")
			if imp == module {
				to, local = ".", true
			}
			if _, known := layers[to]; !local || !known {
				t.Errorf("%s imports unexpected package %q", path, imp)
				continue
			}
			if strings.HasSuffix(name, "_test.go") {
				continue
			}
			if !slices.Contains(layers[from], to) {
				t.Errorf("disallowed import %s -> %s", from, to)
			}
			graph[from] = append(graph[from], to)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	state := map[string]byte{}
	var check func(string)
	check = func(name string) {
		switch state[name] {
		case 1:
			t.Fatalf("import cycle through %s", name)
		case 2:
			return
		}
		state[name] = 1
		for _, dep := range graph[name] {
			check(dep)
		}
		state[name] = 2
	}
	for name := range layers {
		if _, ok := graph[name]; !ok {
			t.Errorf("missing package %s", name)
		}
		check(name)
	}
}
