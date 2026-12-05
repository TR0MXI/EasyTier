#!/usr/bin/env python3
"""Check production crate:: paths. Install script/core-layering-requirements.txt first."""

from collections import defaultdict
from graphlib import CycleError, TopologicalSorter
from pathlib import Path
import sys

from tree_sitter import Language, Parser
import tree_sitter_rust


SCRIPT = Path(__file__).resolve().parent
SRC = SCRIPT.parent / "easytier-core/src"
ALLOWLIST = SCRIPT / "core-layering-allowlist.txt"
# Same rank forbids both directions between distinct modules.
LAYERS = (
    ("foundation",), ("config",), ("packet",),
    ("socket",), ("events", "tunnel"), ("host",),
    ("rpc",), ("peers", "connectivity"), ("listener",), ("gateway",),
    ("process_runtime",), ("instance",), ("management",), ("wasi",),
)
RANK = {name: i for i, layer in enumerate(LAYERS) for name in layer}


def cfg_value(tokens):
    """Three-valued evaluation with test=false and unknown target and features."""
    if len(tokens) == 1 and tokens[0].text == b"test":
        return False
    if len(tokens) != 2 or tokens[1].type != "token_tree":
        return None
    args, group = [], []
    for child in tokens[1].children[1:-1]:
        if child.type == ",":
            args.append(cfg_value(group))
            group = []
        else:
            group.append(child)
    if group:
        args.append(cfg_value(group))
    op = tokens[0].text
    if op == b"not" and len(args) == 1:
        return None if args[0] is None else not args[0]
    if op == b"all":
        return False if False in args else None if None in args else True
    if op == b"any":
        return True if True in args else None if None in args else False
    return None


def paths(node, prefix=()):
    """Expand a path or a grouped use tree to its individual paths."""
    if node.type == "use_list":
        for child in node.named_children:
            yield from paths(child, prefix)
    elif node.type == "use_as_clause":
        yield from paths(node.child_by_field_name("path"), prefix)
    elif node.type in ("scoped_identifier", "scoped_type_identifier", "scoped_use_list"):
        base = node.child_by_field_name("path")
        suffix = node.child_by_field_name("list") or node.child_by_field_name("name")
        if base and suffix:
            for head in paths(base, prefix):
                yield from paths(suffix, head)
    elif node.type == "use_wildcard":
        for child in node.named_children:
            yield from paths(child, prefix)
    elif node.type in ("crate", "super", "self", "identifier", "type_identifier"):
        yield prefix + (node.text.decode().removeprefix("r#"),)


def resolve(module, parts):
    if parts[0] == "crate":
        return parts[1:]
    while parts and parts[0] in ("super", "self"):
        if parts[0] == "super":
            module = module[:-1]
        parts = parts[1:]
    return module + parts


def scan(src=SRC):
    parser = Parser(Language(tree_sitter_rust.language()))
    edges = defaultdict(set)
    modules = set()

    def scan_file(file, module, module_dir):
        root = parser.parse(file.read_bytes()).root_node

        def dependency(parts, owner, node):
            dest = resolve(owner, parts)
            if owner and dest and owner[0] != dest[0]:
                edge = owner[0], dest[0]
            elif (len(owner) >= 2 and len(dest) >= 2 and owner[:2] != dest[:2]
                  and owner[0] == dest[0] and owner[0] in ("connectivity", "gateway", "peers")):
                edge = "::".join(owner[:2]), "::".join(dest[:2])
            else:
                return
            edges[edge].add(f"{file.relative_to(src)}:{node.start_point.row + 1}")

        def visit(node, directory, owner):
            disabled = False
            path_attr = None
            for child in node.named_children:
                kind = child.type
                if kind in ("line_comment", "block_comment"):
                    continue
                if kind in ("attribute_item", "inner_attribute_item"):
                    attr = child.named_children[0]
                    name = attr.named_children[0].text
                    if name == b"cfg":
                        args = attr.child_by_field_name("arguments")
                        if cfg_value(args.children[1:-1]) is False:
                            if kind == "inner_attribute_item":
                                return
                            disabled = True
                    elif name == b"path":
                        path_attr = attr.child_by_field_name("value").named_children[0].text.decode()
                    continue
                if disabled:
                    disabled, path_attr = False, None
                    continue
                if kind == "mod_item":
                    name = child.child_by_field_name("name").text.decode()
                    submodule = owner + (name,)
                    modules.add("::".join(submodule))
                    body = child.child_by_field_name("body")
                    if body:
                        visit(body, directory / name, submodule)
                    else:
                        target = directory / (path_attr or (name + ".rs"))
                        if not target.exists() and not path_attr:
                            target = directory / name / "mod.rs"
                        scan_file(target, submodule, directory / name)
                elif kind == "use_declaration":
                    for parts in paths(child.child_by_field_name("argument")):
                        dependency(parts, owner, child)
                else:
                    if kind in ("scoped_identifier", "scoped_type_identifier"):
                        for parts in paths(child):
                            dependency(parts, owner, child)
                    if kind == "token_tree":
                        # Macro arguments are token trees, including inline crate paths.
                        tokens = child.children
                        for index, token in enumerate(tokens):
                            if token.type in ("crate", "super", "self"):
                                parts = [token.text.decode()]
                                i = index + 1
                                while i + 1 < len(tokens) and tokens[i].type == "::":
                                    parts.append(tokens[i + 1].text.decode())
                                    i += 2
                                if len(parts) > 1:
                                    dependency(tuple(parts), owner, token)
                    if child.named_child_count:
                        visit(child, directory, owner)
                path_attr = None

        visit(root, module_dir, module)

    scan_file(src / "lib.rs", (), src)
    top = {name for name in modules if "::" not in name}
    if top != set(RANK):
        raise SystemExit(f"Update LAYERS for changed modules: {sorted(top ^ set(RANK))}")
    return {edge: loc for edge, loc in edges.items() if set(edge) <= modules}


def main():
    edges = scan()
    forbidden = {edge for edge in edges if edge[1] in RANK and
                 (RANK[edge[0]] <= RANK[edge[1]] or edge == ("gateway", "connectivity"))}
    allowed = {tuple(line.split("#")[0].split()) for line in ALLOWLIST.read_text().splitlines()
               if line.split("#")[0].strip()}
    for edge in sorted(forbidden - allowed):
        print(f"Unexpected {' -> '.join(edge)} at {min(edges[edge])}", file=sys.stderr)
    for edge in sorted(allowed - forbidden):
        print(f"Remove stale allowance {' -> '.join(edge)}", file=sys.stderr)

    graph = TopologicalSorter()
    for source, destination in edges:
        if "::" in source:
            graph.add(source, destination)
    try:
        graph.prepare()
    except CycleError as error:
        cycle = error.args[1]
        for dst, src in zip(cycle, cycle[1:]):
            print(f"Dependency cycle: {src} -> {dst} at {min(edges[src, dst])}", file=sys.stderr)
        return True
    return forbidden != allowed


if __name__ == "__main__":
    sys.exit(main())
