package keyring_test

import (
	"bytes"
	"fmt"
	"go/ast"
	"go/doc"
	"go/parser"
	"go/printer"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

// What Go applications build on: every exported package in the module
// (skipping internal/), its exported constants, variables, functions, types,
// struct fields, interface methods, and exported methods. A rename, accidental
// public subpackage, or signature break shows up here immediately.
//
// For an intentional change: run UPDATE_PUBLIC_API=1 go test -run TestPublicAPI,
// commit testdata/public-api.txt with it, and note it in UPGRADE.md.
func TestPublicAPI(t *testing.T) {
	got := collectGoPublicAPI(t, ".", "keyringauth.com/go")
	fixture := filepath.Join("testdata", "public-api.txt")

	if os.Getenv("UPDATE_PUBLIC_API") != "" {
		if err := os.MkdirAll(filepath.Dir(fixture), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(fixture, []byte(got), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	wantBytes, err := os.ReadFile(fixture)
	if err != nil {
		t.Fatalf("read %s: %v (run UPDATE_PUBLIC_API=1 go test -run TestPublicAPI to create)", fixture, err)
	}
	want := string(wantBytes)
	if got != want {
		t.Fatalf("public API changed; if intentional, run UPDATE_PUBLIC_API=1 go test -run TestPublicAPI and document in UPGRADE.md\n%s", unifiedDiff(want, got))
	}
}

func collectGoPublicAPI(t *testing.T, root, modulePath string) string {
	t.Helper()

	var dirs []string
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if !d.IsDir() {
			return nil
		}
		name := d.Name()
		if path != root && (name == "internal" || name == "testdata" || strings.HasPrefix(name, ".")) {
			return filepath.SkipDir
		}
		entries, err := os.ReadDir(path)
		if err != nil {
			return err
		}
		for _, e := range entries {
			if !e.IsDir() && strings.HasSuffix(e.Name(), ".go") && !strings.HasSuffix(e.Name(), "_test.go") {
				dirs = append(dirs, path)
				break
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	sort.Strings(dirs)

	var out strings.Builder
	for i, dir := range dirs {
		if i > 0 {
			out.WriteByte('\n')
		}
		importPath := modulePath
		if dir != root && dir != "." {
			importPath = modulePath + "/" + filepath.ToSlash(dir)
		}
		fmt.Fprintf(&out, "package %s\n", importPath)
		for _, line := range packageAPI(t, dir) {
			out.WriteString(line)
			out.WriteByte('\n')
		}
	}

	return out.String()
}

func packageAPI(t *testing.T, dir string) []string {
	t.Helper()

	fset := token.NewFileSet()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}

	var files []*ast.File
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".go") || strings.HasSuffix(e.Name(), "_test.go") {
			continue
		}
		f, err := parser.ParseFile(fset, filepath.Join(dir, e.Name()), nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		files = append(files, f)
	}

	pkg, err := doc.NewFromFiles(fset, files, "", doc.PreserveAST)
	if err != nil {
		t.Fatal(err)
	}

	var lines []string
	appendValues := func(vals []*doc.Value) {
		for _, v := range vals {
			lines = append(lines, formatValueDecl(fset, v.Decl)...)
		}
	}

	appendValues(pkg.Consts)
	appendValues(pkg.Vars)

	for _, fn := range pkg.Funcs {
		lines = append(lines, formatFuncDecl(fset, fn.Decl))
	}

	for _, typ := range pkg.Types {
		lines = append(lines, formatTypeDecl(fset, typ.Decl)...)
		appendValues(typ.Consts)
		appendValues(typ.Vars)
		for _, fn := range typ.Funcs {
			lines = append(lines, formatFuncDecl(fset, fn.Decl))
		}
		for _, m := range typ.Methods {
			lines = append(lines, formatFuncDecl(fset, m.Decl))
		}
	}

	sort.Strings(lines)
	return lines
}

func formatValueDecl(fset *token.FileSet, decl *ast.GenDecl) []string {
	var out []string
	kw := decl.Tok.String()
	var prevType ast.Expr
	var prevValues []ast.Expr
	for ordinal, spec := range decl.Specs {
		vs, ok := spec.(*ast.ValueSpec)
		if !ok {
			continue
		}
		typ, values := vs.Type, vs.Values
		if len(values) == 0 && typ == nil && decl.Tok == token.CONST {
			typ, values = prevType, prevValues
		}
		prevType, prevValues = typ, values
		for idx, name := range vs.Names {
			if !name.IsExported() {
				continue
			}
			var b strings.Builder
			fmt.Fprintf(&b, "%s %s", kw, name.Name)
			if typ != nil {
				b.WriteByte(' ')
				b.WriteString(renderNode(fset, typ))
			}
			if idx < len(values) {
				value := values[idx]
				if decl.Tok == token.CONST {
					// Preserve the value of an implicit iota before sorting by name.
					if id, ok := value.(*ast.Ident); ok && id.Name == "iota" {
						fmt.Fprintf(&b, " = %d", ordinal)
					} else {
						fmt.Fprintf(&b, " = %s", singleLine(renderNode(fset, value)))
					}
				} else if typ == nil {
					switch v := value.(type) {
					case *ast.CompositeLit:
						fmt.Fprintf(&b, " %s", renderNode(fset, v.Type))
					case *ast.CallExpr:
						fmt.Fprintf(&b, " = %s(...)", renderNode(fset, v.Fun))
					default:
						fmt.Fprintf(&b, " = %s", singleLine(renderNode(fset, value)))
					}
				}
			}
			out = append(out, b.String())
		}
	}
	return out
}

func formatFuncDecl(fset *token.FileSet, decl *ast.FuncDecl) string {
	clone := *decl
	clone.Doc = nil
	clone.Body = nil
	return singleLine(renderNode(fset, &clone))
}

func formatTypeDecl(fset *token.FileSet, decl *ast.GenDecl) []string {
	var out []string
	for _, spec := range decl.Specs {
		ts, ok := spec.(*ast.TypeSpec)
		if !ok || !ts.Name.IsExported() {
			continue
		}
		clone := *ts
		clone.Doc = nil
		clone.Comment = nil
		header := "type " + clone.Name.Name
		if clone.TypeParams != nil {
			var params []string
			for _, field := range clone.TypeParams.List {
				for _, name := range field.Names {
					params = append(params, name.Name+" "+singleLine(renderNode(fset, field.Type)))
				}
			}
			header += "[" + strings.Join(params, ", ") + "]"
		}
		if clone.Assign.IsValid() {
			header += " ="
		}
		switch u := clone.Type.(type) {
		case *ast.StructType:
			out = append(out, header+" struct")
			for _, f := range u.Fields.List {
				if len(f.Names) == 0 {
					// Embedded field: include only if exported.
					if embeddedExported(f.Type) {
						out = append(out, fmt.Sprintf("  %s.%s", clone.Name.Name, singleLine(renderNode(fset, f.Type))))
					}
					continue
				}
				fieldType := singleLine(renderNode(fset, f.Type))
				for _, n := range f.Names {
					if n.IsExported() {
						out = append(out, fmt.Sprintf("  %s.%s %s", clone.Name.Name, n.Name, fieldType))
					}
				}
			}
		case *ast.InterfaceType:
			out = append(out, header+" interface")
			for _, m := range u.Methods.List {
				if len(m.Names) == 0 {
					out = append(out, fmt.Sprintf("  %s.%s", clone.Name.Name, singleLine(renderNode(fset, m.Type))))
					continue
				}
				sig := singleLine(renderNode(fset, m.Type))
				for _, n := range m.Names {
					if n.IsExported() {
						out = append(out, fmt.Sprintf("  %s.%s %s", clone.Name.Name, n.Name, sig))
					}
				}
			}
		default:
			out = append(out, fmt.Sprintf("%s %s", header, singleLine(renderNode(fset, clone.Type))))
		}
	}
	return out
}

func embeddedExported(expr ast.Expr) bool {
	switch e := expr.(type) {
	case *ast.Ident:
		return e.IsExported()
	case *ast.StarExpr:
		return embeddedExported(e.X)
	case *ast.SelectorExpr:
		return e.Sel.IsExported()
	case *ast.IndexExpr:
		return embeddedExported(e.X)
	case *ast.IndexListExpr:
		return embeddedExported(e.X)
	default:
		return false
	}
}

func renderNode(fset *token.FileSet, node any) string {
	var buf bytes.Buffer
	_ = printer.Fprint(&buf, fset, node)
	return buf.String()
}

func singleLine(s string) string {
	return strings.Join(strings.Fields(s), " ")
}

func unifiedDiff(want, got string) string {
	wLines := strings.Split(want, "\n")
	gLines := strings.Split(got, "\n")
	wSet := make(map[string]int, len(wLines))
	for _, l := range wLines {
		wSet[l]++
	}
	gSet := make(map[string]int, len(gLines))
	for _, l := range gLines {
		gSet[l]++
	}
	var diff strings.Builder
	for _, l := range wLines {
		if gSet[l] == 0 {
			fmt.Fprintf(&diff, "- %s\n", l)
		}
	}
	for _, l := range gLines {
		if wSet[l] == 0 {
			fmt.Fprintf(&diff, "+ %s\n", l)
		}
	}
	return diff.String()
}
