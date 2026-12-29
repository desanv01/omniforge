"""Offline notice coverage for an independently verified Workbench package.

This inventory report never opens a path supplied by a dependency and never
authorizes distribution. Feed it only the release gate's verified file map.
"""
import re

from infra.core.release_gate import require


def coverage(dependencies, files):
    def check_notice(name, expected):
        require(isinstance(name, str) and isinstance(expected, str)
                and re.fullmatch("[a-f0-9]{64}", expected) and files.get(name) == expected,
                "notice missing or digest changed")

    def check_named(name):
        require(isinstance(name, str) and re.fullmatch(r"[a-f0-9]{64}\.txt", name),
                "invalid notice reference")
        check_notice("notices/" + name, name[:-4])

    require(isinstance(dependencies.get("go_runtime"), list) and dependencies["go_runtime"], "missing Go runtime notice")
    for notice in dependencies["go_runtime"]:
        check_named(notice)
    result = {}
    for group in ("web_lock", "go", "cargo", "python"):
        packages = dependencies.get(group)
        require(isinstance(packages, dict) and len(packages) > 0, "missing dependency inventory")
        missing = origin = lock_only = 0
        for row in packages.values():
            require(isinstance(row, dict) and isinstance(row.get("notices"), list), "missing notice list")
            for notice in row["notices"]:
                if group == "python":
                    require(isinstance(notice, dict) and isinstance(notice.get("name"), str)
                            and notice["name"].startswith(".venv/Lib/site-packages/")
                            and ".." not in notice["name"].split("/") and "\\" not in notice["name"]
                            and notice["name"].split("/")[-1].upper().startswith(("LICENSE", "LICENCE", "COPYING", "NOTICE")),
                            "invalid distribution notice")
                    check_notice("rebuild/" + notice["name"], notice.get("sha256"))
                else:
                    check_named(notice)
            if group == "web_lock" and row.get("installed") is False:
                lock_only += 1
                continue
            missing += int(not row["notices"])
            origin += int(any(not isinstance(row.get(k), str) or not row[k].strip() for k in ("origin", "role")))
        result[group] = dict(listed=len(packages), lock_only=lock_only,
                             missing_notices=missing, missing_provenance=origin)
    return result
