"""Dependency manifest parsers for requirements.txt, package.json, package-lock.json, and pyproject.toml."""

from dataclasses import dataclass
import json
import re
import tomllib


@dataclass(frozen=True)
class ParsedDependency:
    ecosystem: str
    package_name: str
    version: str | None


REQ_LINE_RE = re.compile(r"^([A-Za-z0-9_.\-]+)(?:\[[^\]]+\])?(?:\s*(?:==|>=|<=|~=|!=|>|<)\s*([A-Za-z0-9_.\-+]+))?")


def _parse_req_spec(spec: str) -> tuple[str, str | None] | None:
    cleaned = spec.strip().split("#")[0].split(";")[0].strip()
    if not cleaned or cleaned.startswith(("-", "--", "git+", "http://", "https://")):
        return None
    m = REQ_LINE_RE.match(cleaned)
    if not m:
        return None
    return m.group(1), m.group(2)


def parse_manifest_content(filename: str, content: str) -> list[ParsedDependency]:
    name = filename.strip().lower()
    deps: list[ParsedDependency] = []

    if name.endswith("requirements.txt"):
        for line in content.splitlines():
            parsed = _parse_req_spec(line)
            if parsed:
                deps.append(ParsedDependency(ecosystem="PyPI", package_name=parsed[0], version=parsed[1]))
        return deps

    if name.endswith("pyproject.toml"):
        data = tomllib.loads(content)
        project_deps = data.get("project", {}).get("dependencies", [])
        for spec in project_deps:
            parsed = _parse_req_spec(str(spec))
            if parsed:
                deps.append(ParsedDependency(ecosystem="PyPI", package_name=parsed[0], version=parsed[1]))
        return deps

    if name.endswith("package-lock.json"):
        data = json.loads(content)
        packages = data.get("packages", {})
        for pkg_path, meta in packages.items():
            if not pkg_path:
                continue
            pkg_name = pkg_path.split("node_modules/")[-1]
            ver = meta.get("version") if isinstance(meta, dict) else None
            deps.append(ParsedDependency(ecosystem="npm", package_name=pkg_name, version=ver))
        if not deps and isinstance(data.get("dependencies"), dict):
            for pkg_name, meta in data["dependencies"].items():
                ver = meta.get("version") if isinstance(meta, dict) else None
                deps.append(ParsedDependency(ecosystem="npm", package_name=pkg_name, version=ver))
        return deps

    if name.endswith("package.json"):
        data = json.loads(content)
        for section in ("dependencies", "devDependencies"):
            block = data.get(section, {})
            if isinstance(block, dict):
                for pkg_name, ver in block.items():
                    clean_ver = str(ver).lstrip("^~>=< ") or None
                    deps.append(ParsedDependency(ecosystem="npm", package_name=pkg_name, version=clean_ver))
        return deps

    raise ValueError(
        f"Unsupported manifest format '{filename}'. Supported: requirements.txt, pyproject.toml, package.json, package-lock.json."
    )
