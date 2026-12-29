# tests/verify_coverage.py
# -*- coding: utf-8 -*-
"""Programmatic AST + sys.settrace/threading.settrace function-coverage gate."""

import argparse
import ast
from collections import defaultdict
import os
import sys
import threading
import unittest

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.realpath(__file__)))
EXCLUDED_DIRS = {"tests", ".git", "__pycache__", ".venv", "venv", "NE_Scan.app", "build", "dist"}


def collect_python_files(root_dir, prefix=None):
    """Collect all non-test .py files under root_dir (excluding tests/, .git/, __pycache__/)."""
    files = []
    for dirpath, dirnames, filenames in os.walk(root_dir):
        dirnames[:] = sorted(d for d in dirnames if d not in EXCLUDED_DIRS)
        for filename in sorted(filenames):
            if not filename.endswith(".py"):
                continue
            abs_path = os.path.abspath(os.path.join(dirpath, filename))
            rel_path = os.path.relpath(abs_path, root_dir)
            if prefix and not rel_path.startswith(prefix):
                continue
            files.append(abs_path)
    return files


def collect_ast_functions(file_paths):
    """Collect (abs_path, start_lineno, end_lineno, qualname) for every def/async def."""
    definitions = []
    for abs_path in file_paths:
        with open(abs_path, "r", encoding="utf-8") as fh:
            source = fh.read()
        tree = ast.parse(source, filename=abs_path)

        def walk(node, scope):
            for child in ast.iter_child_nodes(node):
                if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    qualname = ".".join(scope + [child.name])
                    start_lineno = min(
                        [d.lineno for d in child.decorator_list] + [child.lineno]
                    )
                    end_lineno = getattr(child, "end_lineno", child.lineno)
                    definitions.append((abs_path, start_lineno, end_lineno, qualname))
                    walk(child, scope + [child.name])
                elif isinstance(child, ast.ClassDef):
                    walk(child, scope + [child.name])
                else:
                    walk(child, scope)

        walk(tree, [])
    return definitions


def run_coverage_gate(prefix=None, test_pattern="test_*.py", verbosity=1):
    """Run unittest suite under sys.settrace + threading.settrace and audit coverage."""
    if REPO_ROOT not in sys.path:
        sys.path.insert(0, REPO_ROOT)

    py_files = collect_python_files(REPO_ROOT, prefix=prefix)
    # Include scripts/ and packaging/ Python tooling in repo-wide coverage when unfiltered
    if not prefix:
        project_root = os.path.abspath(os.path.join(REPO_ROOT, ".."))
        for extra_dir in ("scripts", "packaging"):
            candidate_dir = os.path.join(project_root, extra_dir)
            if os.path.isdir(candidate_dir):
                py_files.extend(collect_python_files(candidate_dir))
    definitions = collect_ast_functions(py_files)

    by_file = defaultdict(list)
    exact_map = {}
    for item in definitions:
        abs_path, start_lineno, end_lineno, qualname = item
        by_file[abs_path].append(item)
        exact_map[(abs_path, start_lineno)] = item

    tracked_files = set(py_files)
    call_counts = defaultdict(int)
    lock = threading.Lock()

    def resolve_definition(abs_path, first_lineno):
        exact = exact_map.get((abs_path, first_lineno))
        if exact is not None:
            return exact
        candidates = [
            item
            for item in by_file.get(abs_path, ())
            if item[1] <= first_lineno <= item[2]
        ]
        if not candidates:
            return None
        return min(candidates, key=lambda item: (item[2] - item[1], -item[1]))

    def trace_fn(frame, event, arg):
        if event == "call":
            abs_path = os.path.abspath(frame.f_code.co_filename)
            if abs_path in tracked_files:
                matched = resolve_definition(abs_path, frame.f_code.co_firstlineno)
                if matched is not None:
                    with lock:
                        call_counts[matched] += 1
        frame.f_trace = None
        return None

    loader = unittest.TestLoader()
    suite = loader.discover(os.path.join(REPO_ROOT, "tests"), pattern=test_pattern)
    runner = unittest.TextTestRunner(verbosity=verbosity)

    sys.settrace(trace_fn)
    threading.settrace(trace_fn)
    try:
        result = runner.run(suite)
    finally:
        threading.settrace(None)
        sys.settrace(None)

    print("\n=== Programmatic Function Coverage Summary ===")
    total_funcs = 0
    total_covered = 0
    missing_all = []

    for abs_path in py_files:
        file_defs = by_file.get(abs_path, [])
        covered = sum(1 for d in file_defs if call_counts[d] > 0)
        count = len(file_defs)
        total_funcs += count
        total_covered += covered
        rel_path = os.path.relpath(abs_path, REPO_ROOT)
        pct = (100.0 * covered / count) if count else 100.0
        print(f"  {rel_path}: {covered}/{count} ({pct:.1f}%)")
        for d in file_defs:
            if call_counts[d] == 0:
                missing_all.append((rel_path, d[1], d[3]))

    overall_pct = (100.0 * total_covered / total_funcs) if total_funcs else 100.0
    print(f"TOTAL: {total_covered}/{total_funcs} ({overall_pct:.1f}%) across {len(py_files)} files")

    if missing_all:
        print("\nUncovered functions/methods:")
        for rel_path, lineno, qualname in missing_all:
            print(f"  - {rel_path}:{lineno} {qualname}")

    tests_ok = result.wasSuccessful()
    cov_ok = len(missing_all) == 0
    return 0 if (tests_ok and cov_ok) else 1


def main():
    parser = argparse.ArgumentParser(description="NE_Scan AST + settrace function coverage gate")
    parser.add_argument("--prefix", default=None, help="Optional relative path prefix filter")
    parser.add_argument("--pattern", default="test_*.py", help="Unittest discovery pattern")
    parser.add_argument("-v", "--verbose", action="store_true", help="Verbose unittest output")
    args = parser.parse_args()
    sys.exit(
        run_coverage_gate(
            prefix=args.prefix,
            test_pattern=args.pattern,
            verbosity=2 if args.verbose else 1,
        )
    )


if __name__ == "__main__":
    main()
