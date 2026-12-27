#!/usr/bin/env python3
"""Bounded CMake configure-event receipt. Never copy paths, source or output."""
import argparse
import json
import re
from pathlib import Path

LIMIT = 32 * 1024 * 1024
KINDS = {"try_compile-v1", "try_run-v1"}
THREADS = {"CMAKE_HAVE_LIBC_PTHREAD", "CMAKE_HAVE_PTHREAD_CREATE", "CMAKE_HAVE_PTHREADS_CREATE", "THREADS_HAVE_PTHREAD_ARG", "CMAKE_HAVE_PTHREAD_H"}


def category(variable):
    if re.fullmatch(r"CMAKE_(?:C|CXX|CUDA)_ABI_COMPILED", variable):
        return "compiler_abi"
    if re.fullmatch(r"CMAKE_(?:C|CXX|CUDA)_COMPILER_WORKS", variable):
        return "compiler_works"
    if variable in THREADS:
        return "thread_feature"
    if variable.startswith("GGML_"):
        return "ggml_feature"
    return "other"


def summarize(text):
    if text.count("\n---\n") > 1 or text.count("\nevents:\n") != 1:
        raise ValueError("expected one configure-event document")
    counts = {k: {"passed": 0, "failed": 0} for k in ("compiler_abi", "compiler_works", "thread_feature", "ggml_feature", "other")}
    events = re.split(r"^  -\s*$", text, flags=re.M)
    relevant = 0
    for event in events[1:]:
        kinds = re.findall(r'^    kind: "([a-z_]+-v\d+)"\s*$', event, re.M)
        if len(kinds) != 1:
            raise ValueError("unrecognized event shape")
        if kinds[0] not in KINDS:
            if kinds[0].startswith(("try_compile-", "try_run-")):
                raise ValueError("unsupported CMake probe event version")
            continue
        build = re.search(r"^    buildResult:\s*\n(.*?)(?=^    \w+:|\Z)", event, re.M | re.S)
        if not build:
            raise ValueError("missing build result")
        variables = re.findall(r'^      variable: "([A-Za-z_][A-Za-z0-9_]*)"\s*$', build[1], re.M)
        exits = re.findall(r"^      exitCode: (-?\d+)\s*$", build[1], re.M)
        if len(variables) != 1 or len(exits) != 1:
            raise ValueError("ambiguous build result")
        counts[category(variables[0])]["passed" if int(exits[0]) == 0 else "failed"] += 1
        relevant += 1
    if relevant < 1 or relevant > 10000:
        raise ValueError("unexpected configure probe count")
    return {"probe_builds": relevant, "nonzero_probe_builds": sum(v["failed"] for v in counts.values()), "categories": counts}


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("input", type=Path)
    p.add_argument("output", type=Path)
    a = p.parse_args()
    if a.input.is_symlink() or not a.input.is_file() or a.input.stat().st_size > LIMIT:
        raise ValueError("configure log outside bounds")
    with a.input.open("rb") as handle:
        raw = handle.read(LIMIT + 1)
    if not 0 < len(raw) <= LIMIT:
        raise ValueError("configure log outside bounds")
    result = summarize(raw.decode("utf-8", "strict").replace("\r\n", "\n"))
    result["log_bytes"] = len(raw)
    with a.output.open("x", encoding="utf-8") as out:
        json.dump(result, out, indent=2)
        out.write("\n")


if __name__ == "__main__":
    main()
