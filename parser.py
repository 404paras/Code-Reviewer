"""Python syntax extraction. Source is parsed, never imported or executed."""

import ast
import io
import tokenize
from collections import defaultdict
from pathlib import Path

import tree_sitter as ts
import tree_sitter_python

PYTHON_LANGUAGE = ts.Language(tree_sitter_python.language())
EXCLUDED = {".git", "__pycache__", "venv", ".venv", "node_modules", "vendor", "build", "dist",
            ".reviewer-state", ".review-cache", ".pytest_cache", ".mypy_cache", ".ruff_cache"}


def decode_python(source):
    encoding, _ = tokenize.detect_encoding(io.BytesIO(source).readline)
    return source.decode(encoding)


def module_name(file):
    parts = list(Path(file).with_suffix("").parts)
    if parts[0] == "src":
        parts.pop(0)
    if parts[-1] == "__init__" and len(parts) > 1:
        parts.pop()
    return ".".join(parts)


class CodeParser:
    def __init__(self):
        self.parser = ts.Parser(PYTHON_LANGUAGE)

    def parse_file(self, file_path):
        source = Path(file_path).read_bytes()
        return source, self.parser.parse(source)


def scope_bindings(node, module, is_package):
    """Conservative bindings: a reassigned import is not treated as a call edge."""
    imports, shadows, values = {}, set(), set()

    class Bindings(ast.NodeVisitor):
        def visit_Import(self, item):
            for alias in item.names:
                imports[alias.asname or alias.name.split(".")[0]] = (
                    alias.name if alias.asname else alias.name.split(".")[0]
                )

        def visit_ImportFrom(self, item):
            prefix = item.module or ""
            if item.level:
                package = module.split(".") if is_package else module.split(".")[:-1]
                if item.level > len(package):
                    prefix = "<unresolved-relative-import>"
                else:
                    prefix = ".".join(package[:len(package) - item.level + 1] + ([prefix] if prefix else []))
            for alias in item.names:
                if alias.name != "*":
                    imports[alias.asname or alias.name] = f"{prefix}.{alias.name}" if prefix else alias.name

        def visit_Name(self, item):
            if isinstance(item.ctx, (ast.Store, ast.Del)):
                shadows.add(item.id)
                values.add(item.id)

        def visit_FunctionDef(self, item):
            shadows.add(item.name)

        visit_AsyncFunctionDef = visit_FunctionDef

        def visit_ClassDef(self, item):
            shadows.add(item.name)

        def visit_Lambda(self, item):
            pass

        def visit_ExceptHandler(self, item):
            if item.name:
                shadows.add(item.name)
                values.add(item.name)
            self.generic_visit(item)

    visitor = Bindings()
    for statement in node.body:
        visitor.visit(statement)
    if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
        args = node.args
        values.update(a.arg for a in args.posonlyargs + args.args + args.kwonlyargs)
        values.update(a.arg for a in (args.vararg, args.kwarg) if a)
        shadows.update(values)
    return imports, shadows, values


class SymbolExtractor:
    """Keep the existing extractor interface; use AST for Python scope semantics."""
    def __init__(self, source, tree, file_path, root):
        self.source, self.tree = source, tree
        self.file = Path(file_path).relative_to(Path(root)).as_posix()
        self.module = module_name(self.file)

    def extract_symbols(self):
        text = decode_python(self.source)
        lines = text.splitlines()
        syntax = ast.parse(text, filename=self.file)
        symbols, references = [], []
        is_package = Path(self.file).name == "__init__.py"
        module_id = f"{self.module}.$module"

        def source_range(node):
            start = min([node.lineno] + [d.lineno for d in getattr(node, "decorator_list", [])])
            end = node.end_lineno
            return start, end, "\n".join(lines[start - 1:end])

        def visit_scope(node, qualified, inherited_imports, inherited_shadows, parent=None, class_name=None, inherited_values=None):
            local_imports, local_shadows, local_values = scope_bindings(node, self.module, is_package)
            imports = {k: v for k, v in inherited_imports.items() if k not in local_shadows}
            imports.update({k: v for k, v in local_imports.items() if k not in local_shadows})
            shadows = (inherited_shadows | local_shadows) - set(imports)
            values = ((inherited_values or set()) | local_values) - set(imports)
            if isinstance(node, ast.Module):
                start, end = 1, max(1, len(lines))
                # Preserve original line positions but omit definition bodies from module context.
                module_lines = lines.copy()
                for item in node.body:
                    if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                        first, last, _ = source_range(item)
                        module_lines[first - 1:last] = [""] * (last - first + 1)
                body = "\n".join(module_lines)
                kind, name = "module", self.module
            else:
                start, end, body = source_range(node)
                kind = "class" if isinstance(node, ast.ClassDef) else "function"
                name = node.name
            symbol = {
                "name": name, "qualified_name": qualified, "type": kind,
                "file": self.file, "start_line": start, "end_line": end,
                "source": body, "parent": parent, "class_name": class_name,
                "imports": imports, "shadowed_names": sorted(shadows),
                "value_bindings": sorted(values),
                "defined_names": sorted(local_shadows | set(local_imports)),
                "parameters": [], "signature": None, "decorators": [],
                "calls": [], "call_sites": [], "route": None,
            }
            if not isinstance(node, ast.Module):
                symbol["decorators"] = [ast.unparse(d) for d in node.decorator_list]
            if kind == "function":
                symbol["signature"] = ast.unparse(node.args)
                symbol["returns"] = ast.unparse(node.returns) if node.returns else None
                symbol["parameters"] = [a.arg for a in node.args.posonlyargs + node.args.args + node.args.kwonlyargs]
                for decorator in node.decorator_list:
                    if isinstance(decorator, ast.Call) and isinstance(decorator.func, ast.Attribute):
                        if decorator.func.attr in {"get", "post", "put", "delete", "patch"} and decorator.args:
                            path = decorator.args[0]
                            if isinstance(path, ast.Constant) and isinstance(path.value, str):
                                symbol["route"] = {"method": decorator.func.attr.upper(), "path": path.value}
            symbols.append(symbol)

            class Visitor(ast.NodeVisitor):
                def visit_FunctionDef(visitor, item):
                    child = f"{self.module}.{item.name}" if kind == "module" else f"{qualified}.{item.name}"
                    for expression in item.decorator_list + item.args.defaults + [v for v in item.args.kw_defaults if v]:
                        visitor.visit(expression)
                    # Class scope is not a lexical enclosing scope for method bodies.
                    outer_imports = inherited_imports if kind == "class" else imports
                    outer_shadows = inherited_shadows if kind == "class" else shadows
                    outer_values = inherited_values if kind == "class" else values
                    visit_scope(item, child, outer_imports, outer_shadows, qualified,
                                qualified if kind == "class" else None, outer_values)

                visit_AsyncFunctionDef = visit_FunctionDef

                def visit_ClassDef(visitor, item):
                    child = f"{self.module}.{item.name}" if kind == "module" else f"{qualified}.{item.name}"
                    for expression in item.decorator_list + item.bases:
                        visitor.visit(expression)
                    visit_scope(item, child, imports, shadows, qualified, inherited_values=values)

                def visit_Call(visitor, item):
                    name = ast.unparse(item.func)
                    site = {"name": name, "caller": qualified, "file": self.file,
                            "line": item.lineno, "end_line": item.end_lineno}
                    symbol["calls"].append(name)
                    symbol["call_sites"].append(site)
                    visitor.generic_visit(item)

                def visit_Name(visitor, item):
                    if isinstance(item.ctx, ast.Load):
                        references.append({"name": item.id, "symbol": qualified, "line": item.lineno})

            visitor = Visitor()
            for statement in node.body:
                visitor.visit(statement)

        visit_scope(syntax, module_id, {}, set())
        return {"module": self.module, "file": self.file, "source": text,
                "imports": symbols[0]["imports"], "symbols": symbols, "references": references}


class ReferenceResolver:
    def __init__(self, extracted_files):
        self.files = extracted_files
        self.symbol_table, self.module_table = {}, {}
        self.graph, self.reverse_graph = defaultdict(set), defaultdict(set)
        self.call_sites, self.unresolved_calls = [], []
        self.duplicates = set()

    def build_symbol_table(self):
        for data in self.files:
            self.module_table[data["module"]] = data
            for symbol in data["symbols"]:
                name = symbol["qualified_name"]
                if name in self.symbol_table:
                    self.duplicates.add(name)
                self.symbol_table[name] = symbol

    def resolve_call(self, caller, call_name, imports, module):
        symbol = self.symbol_table[caller]
        first = call_name.split(".")[0]
        candidates = []
        if first in {"self", "cls"} and symbol.get("class_name"):
            candidates.append(symbol["class_name"] + call_name[len(first):])
        elif first in imports:
            candidates.append(imports[first] + call_name[len(first):])
        else:
            if first in symbol.get("value_bindings", []):
                return None
            # Lexical function definitions can shadow imports, but assigned values and
            # parameters cannot safely be resolved by spelling alone.
            scope = caller
            while scope and scope != module:
                if self.symbol_table.get(scope, {}).get("type") != "class":
                    candidates.append(f"{scope}.{call_name}")
                scope = scope.rsplit(".", 1)[0] if "." in scope else ""
            candidates.append(f"{module}.{call_name}")
            if first in symbol.get("shadowed_names", []):
                binding = f"{caller}.{first}"
                parent_binding = f"{symbol.get('parent')}.{first}"
                module_binding = f"{module}.{first}"
                args = set(symbol.get("parameters", []))
                if first in args or not any(n in self.symbol_table for n in (binding, parent_binding, module_binding)):
                    return None
        for candidate in candidates:
            if candidate in self.symbol_table and candidate not in self.duplicates:
                return candidate
        return None

    def resolve(self):
        self.build_symbol_table()
        for data in self.files:
            for symbol in data["symbols"]:
                caller = symbol["qualified_name"]
                for site in symbol["call_sites"]:
                    target = self.resolve_call(caller, site["name"], symbol["imports"], data["module"])
                    resolved = {**site, "target": target, "status": "resolved" if target else "unresolved"}
                    self.call_sites.append(resolved)
                    if target:
                        self.graph[caller].add(target)
                        self.reverse_graph[target].add(caller)
                    else:
                        self.unresolved_calls.append(resolved)
        return {k: sorted(v) for k, v in sorted(self.graph.items())}


def assemble_index(files):
    resolver = ReferenceResolver(files)
    graph = resolver.resolve()
    return {"files": files, "call_graph": graph,
            "reverse_call_graph": {k: sorted(v) for k, v in sorted(resolver.reverse_graph.items())},
            "call_sites": resolver.call_sites, "unresolved_calls": resolver.unresolved_calls,
            "ambiguous_symbols": sorted(resolver.duplicates)}


class CodebaseIndexer:
    """Local-file compatibility entry point; the CLI adds saved baseline support."""
    def __init__(self, root):
        self.root = Path(root).resolve()
        self.parser = CodeParser()

    def index(self):
        files, gaps = [], []
        for path in sorted(self.root.rglob("*.py")):
            if any(part in EXCLUDED for part in path.relative_to(self.root).parts):
                continue
            try:
                source, tree = self.parser.parse_file(path)
                files.append(SymbolExtractor(source, tree, path, self.root).extract_symbols())
            except (SyntaxError, UnicodeError, LookupError, OSError) as error:
                gaps.append({"file": path.relative_to(self.root).as_posix(), "reason": str(error)})
        return {**assemble_index(files), "gaps": gaps}


if __name__ == "__main__":
    import argparse
    import json
    cli = argparse.ArgumentParser(description="Index a Python directory without executing code")
    cli.add_argument("root")
    cli.add_argument("--output", default="index.json")
    args = cli.parse_args()
    result = CodebaseIndexer(args.root).index()
    Path(args.output).write_text(json.dumps(result, indent=2), encoding="utf-8")
    print(f"Wrote {len(result['files'])} files to {args.output}")
