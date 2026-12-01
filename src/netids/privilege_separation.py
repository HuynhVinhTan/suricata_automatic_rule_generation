"""Small, fail-closed primitives for the G5 root/operator split."""

from __future__ import annotations

import hashlib
import json
import os
import re
import stat
import subprocess
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path

import yaml

try:
    import grp
except ModuleNotFoundError:  # pragma: no cover - Windows has no POSIX group database.
    class _MissingGroupDatabase:
        @staticmethod
        def getgrnam(_name):
            raise KeyError(_name)

        @staticmethod
        def getgrall():
            return ()

    grp = _MissingGroupDatabase()

try:
    import pwd
except ModuleNotFoundError:  # pragma: no cover - Windows has no POSIX passwd database.
    class _MissingPasswordDatabase:
        @staticmethod
        def getpwnam(_name):
            raise KeyError(_name)

    pwd = _MissingPasswordDatabase()


SERVICE_USER = "suricata-g5"
SERVICE_GROUP = "suricata-g5"
SERVICE_UID = 999
SERVICE_GID = 982
ACL_SUBPROCESS_TIMEOUT_SECONDS = 2.0


class PrivilegeSeparationError(RuntimeError):
    """A required privilege, identity, or ACL invariant was not proven."""


@dataclass(frozen=True)
class ServiceAccount:
    username: str
    uid: int
    gid: int
    group_name: str
    shell: str
    home: str


@dataclass(frozen=True)
class ProcIdentity:
    uid_fields: tuple[int, ...]
    gid_fields: tuple[int, ...]
    groups: tuple[int, ...]
    state: str
    cap_eff: str = ""

    @property
    def uid(self) -> int:
        return self.uid_fields[0]

    @property
    def gid(self) -> int:
        return self.gid_fields[0]

    @property
    def all_root(self) -> bool:
        return bool(self.uid_fields) and all(uid == 0 for uid in self.uid_fields) and all(
            gid == 0 for gid in self.gid_fields
        )

    def is_expected(self, uid: int = SERVICE_UID, gid: int = SERVICE_GID) -> bool:
        return (
            len(self.uid_fields) == 4
            and len(self.gid_fields) == 4
            and all(value == uid for value in self.uid_fields)
            and all(value == gid for value in self.gid_fields)
            and 0 not in self.groups
        )


@dataclass(frozen=True)
class AttemptAccessPaths:
    attempt_root: Path
    runtime_dir: Path
    rules_dir: Path
    active_rules: Path
    logs_dir: Path
    effective_config: Path
    referenced_files: tuple[Path, ...] = ()
    runtime_output_files: tuple[Path, ...] = ()


@dataclass(frozen=True)
class AclMutation:
    path: Path
    selector: str
    previous_entry: str | None


class AclTransaction:
    """Records only this attempt's ACL mutations and reverses them safely."""

    def __init__(self, *, runner=subprocess.run, deadline_monotonic=None):
        self.runner = runner
        self.deadline_monotonic = deadline_monotonic
        self.mutations: list[AclMutation] = []
        self.rollback_attempted = False
        self.rolled_back = False

    def add(self, path: Path, selector: str, previous_entry: str | None) -> None:
        if any(mutation.path == path and mutation.selector == selector for mutation in self.mutations):
            return
        self.mutations.append(AclMutation(Path(path), selector, previous_entry))

    def rollback(self) -> None:
        if self.rollback_attempted:
            if self.rolled_back:
                return
            raise PrivilegeSeparationError("ACL rollback previously failed")
        self.rollback_attempted = True
        failures = []
        for mutation in reversed(self.mutations):
            try:
                if mutation.previous_entry is None:
                    _run_setfacl(
                        ["setfacl", "-x", mutation.selector, str(mutation.path)],
                        runner=self.runner, error_prefix="ACL rollback failed",
                        deadline_monotonic=self.deadline_monotonic,
                    )
                else:
                    _run_setfacl(
                        ["setfacl", "-m", mutation.previous_entry, str(mutation.path)],
                        runner=self.runner, error_prefix="ACL rollback failed",
                        deadline_monotonic=self.deadline_monotonic,
                    )
                if _existing_acl_entry(
                    mutation.path, mutation.selector, runner=self.runner,
                    deadline_monotonic=self.deadline_monotonic,
                ) != mutation.previous_entry:
                    raise PrivilegeSeparationError(
                        f"ACL rollback verification failed for {mutation.path}"
                    )
            except PrivilegeSeparationError as exc:
                failures.append(str(exc))
        self.rolled_back = not failures
        if failures:
            raise PrivilegeSeparationError("ACL rollback failed: " + "; ".join(failures)[:512])


def require_root_operator() -> None:
    geteuid = getattr(os, "geteuid", None)
    if geteuid is None or geteuid() != 0:
        raise PrivilegeSeparationError("root operator with EUID 0 is required")


def require_root_operator_if_supported() -> None:
    """Reject non-root POSIX operators while keeping offline Windows tests portable."""
    if hasattr(os, "geteuid"):
        require_root_operator()


def lookup_service_account(
    username: str = SERVICE_USER, group_name: str = SERVICE_GROUP,
) -> ServiceAccount:
    try:
        user = pwd.getpwnam(username)
        group = grp.getgrnam(group_name)
    except (KeyError, OSError) as exc:
        raise PrivilegeSeparationError("dedicated Suricata service account is unavailable") from exc
    shell = str(getattr(user, "pw_shell", ""))
    home = str(getattr(user, "pw_dir", ""))
    if (
        getattr(user, "pw_name", None) != username
        or getattr(group, "gr_name", None) != group_name
        or getattr(user, "pw_uid", None) != SERVICE_UID
        or getattr(user, "pw_gid", None) != SERVICE_GID
        or getattr(group, "gr_gid", None) != SERVICE_GID
        or shell not in ("/usr/sbin/nologin", "/sbin/nologin")
        or home not in ("", "/nonexistent", "/var/empty")
    ):
        raise PrivilegeSeparationError("dedicated Suricata service account identity is unsafe")
    for supplementary in getattr(grp, "getgrall", lambda: ())():
        if getattr(supplementary, "gr_gid", None) == 0 and username in getattr(supplementary, "gr_mem", ()):
            raise PrivilegeSeparationError("service account has supplementary root group")
    return ServiceAccount(username, SERVICE_UID, SERVICE_GID, group_name, shell, home)


def _run_setfacl(
    argv: list[str], *, runner=subprocess.run, error_prefix="ACL application failed",
    deadline_monotonic=None,
) -> None:
    timeout = ACL_SUBPROCESS_TIMEOUT_SECONDS
    if deadline_monotonic is not None:
        remaining = deadline_monotonic - time.monotonic()
        if remaining <= 0:
            raise PrivilegeSeparationError("attempt deadline expired before ACL operation")
        timeout = min(timeout, remaining)
    try:
        result = runner(
            argv, capture_output=True, text=True, timeout=timeout, check=False, shell=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise PrivilegeSeparationError(error_prefix) from exc
    if result.returncode != 0:
        raise PrivilegeSeparationError(error_prefix + ": " + str(getattr(result, "stderr", ""))[:512])


def _access_specs(paths: AttemptAccessPaths, username: str) -> tuple[tuple[str, Path], ...]:
    root = Path(paths.attempt_root).resolve()
    specs = [
        ("--x", Path(paths.attempt_root)),
        ("-wx", Path(paths.runtime_dir)),
        ("--x", Path(paths.rules_dir)),
        ("r--", Path(paths.active_rules)),
        ("--x", Path(paths.logs_dir)),
        ("r--", Path(paths.effective_config)),
    ]
    for output in paths.runtime_output_files:
        output = Path(output)
        parent = output.parent
        while parent != root:
            if not parent.is_relative_to(root):
                raise PrivilegeSeparationError("runtime output directory is outside the current attempt")
            specs.append(("--x", parent))
            parent = parent.parent
        specs.append(("rw-", output))
    for reference in paths.referenced_files:
        reference = Path(reference)
        parent = reference.parent
        while parent != root:
            if not parent.is_relative_to(root):
                raise PrivilegeSeparationError("referenced ACL directory is outside the current attempt")
            specs.append(("--x", parent))
            parent = parent.parent
        specs.append(("r--", reference))
    deduplicated = []
    seen = set()
    for permission, path in specs:
        key = (permission, Path(path))
        if key not in seen:
            seen.add(key)
            deduplicated.append((permission, Path(path)))
    return tuple(deduplicated)


def plan_acl_operations(
    paths: AttemptAccessPaths, *, active_rules_replacements: int = 2,
    initial_rules_replacements: int = 1,
) -> dict:
    """Count the success-path ACL subprocess calls without mutating ACLs."""
    if (
        type(active_rules_replacements) is not int or active_rules_replacements < 0
        or type(initial_rules_replacements) is not int or initial_rules_replacements < 0
    ):
        raise PrivilegeSeparationError("active rules ACL replacement count is invalid")
    access_specs = _access_specs(paths, SERVICE_USER)
    access_count = len(access_specs)
    target_plan = [
        [permission, str(Path(path).resolve())]
        for permission, path in access_specs
    ]
    target_plan_sha256 = hashlib.sha256(
        json.dumps(target_plan, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    ).hexdigest()
    output_count = len(paths.runtime_output_files)
    replacement_operations = 2 * active_rules_replacements
    initial_replacement_operations = 2 * initial_rules_replacements
    cleanup_operations = 2 * access_count
    total_operations = (
        2 * access_count + 2 * output_count
        + replacement_operations + initial_replacement_operations + cleanup_operations
    )
    return {
        "acl_target_count": access_count,
        "acl_targets_sha256": target_plan_sha256,
        "runtime_output_count": output_count,
        "active_rules_replacements": active_rules_replacements,
        "initial_rules_replacements": initial_rules_replacements,
        "initial_inspections": access_count,
        "initial_mutations": access_count,
        "runtime_output_verifications": 2 * output_count,
        "active_rules_replacement_operations": replacement_operations,
        "initial_rules_replacement_operations": initial_replacement_operations,
        "restore_mutations": access_count,
        "restore_verifications": access_count,
        "cleanup_operations": cleanup_operations,
        "total_operations": total_operations,
        "operation_timeout_seconds": ACL_SUBPROCESS_TIMEOUT_SECONDS,
        "cleanup_seconds": cleanup_operations * ACL_SUBPROCESS_TIMEOUT_SECONDS,
        "total_seconds": total_operations * ACL_SUBPROCESS_TIMEOUT_SECONDS,
    }


_PROTECTED_ROOTS = tuple(
    Path(path) for path in (
        "/etc/suricata", "/var/lib/suricata", "/var/log/suricata",
        "/run/suricata", "/var/run/suricata",
    )
)


def _protected(path: Path) -> bool:
    resolved = Path(path).resolve()
    return any(resolved == root or resolved.is_relative_to(root) for root in _PROTECTED_ROOTS)


def _validate_acl_targets(paths: AttemptAccessPaths, username: str) -> None:
    if Path(paths.attempt_root).is_symlink():
        raise PrivilegeSeparationError("ACL target is missing or symlinked")
    root = Path(paths.attempt_root).resolve()
    if _protected(root):
        raise PrivilegeSeparationError("ACL target overlaps protected Suricata path")
    for _permission, path in _access_specs(paths, username):
        path = Path(path)
        if path == paths.active_rules and not path.exists():
            continue
        _reject_symlink_components(path)
        if path.is_symlink() or not path.exists():
            raise PrivilegeSeparationError(f"ACL target is missing or symlinked: {path}")
        resolved = path.resolve()
        if not resolved.is_relative_to(root) or _protected(resolved):
            raise PrivilegeSeparationError("ACL target is outside the current attempt")


def _existing_acl_entry(
    path: Path, selector: str, *, runner=subprocess.run, deadline_monotonic=None,
) -> str | None:
    timeout = ACL_SUBPROCESS_TIMEOUT_SECONDS
    if deadline_monotonic is not None:
        remaining = deadline_monotonic - time.monotonic()
        if remaining <= 0:
            raise PrivilegeSeparationError("attempt deadline expired before ACL inspection")
        timeout = min(timeout, remaining)
    try:
        result = runner(
            ["getfacl", "--absolute-names", "-cp", str(path)],
            capture_output=True, text=True, timeout=timeout, check=False, shell=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise PrivilegeSeparationError("ACL inspection failed") from exc
    if result.returncode != 0:
        raise PrivilegeSeparationError(
            "ACL inspection failed: " + str(getattr(result, "stderr", ""))[:512]
        )
    prefix = selector + ":"
    return next((line for line in result.stdout.splitlines() if line.startswith(prefix)), None)


def apply_attempt_acls(
    paths: AttemptAccessPaths, *, username: str = SERVICE_USER, runner=subprocess.run,
    deadline_monotonic=None,
) -> AclTransaction:
    """Grant only the attempt files needed by the Suricata child."""
    _validate_acl_targets(paths, username)
    transaction = AclTransaction(runner=runner, deadline_monotonic=deadline_monotonic)
    try:
        for permission, path in _access_specs(paths, username):
            if path == paths.active_rules and not path.exists():
                continue
            selector = f"user:{username}"
            previous = _existing_acl_entry(
                path, selector, runner=runner, deadline_monotonic=deadline_monotonic,
            )
            _run_setfacl(
                ["setfacl", "-m", f"{selector}:{permission}", str(path)], runner=runner,
                deadline_monotonic=deadline_monotonic,
            )
            transaction.add(path, selector, previous)
        verify_runtime_output_access(
            paths, username=username, runner=runner,
            deadline_monotonic=deadline_monotonic,
        )
    except PrivilegeSeparationError as exc:
        try:
            transaction.rollback()
        except PrivilegeSeparationError as rollback_exc:
            raise PrivilegeSeparationError(
                f"ACL application failed; ACL rollback failed: {rollback_exc}"
            ) from exc
        raise PrivilegeSeparationError(f"ACL application failed: {exc}") from exc
    return transaction


def _acl_permissions(entry: str | None) -> str:
    if not entry:
        return ""
    value = entry.split()[0].rsplit(":", 1)[-1]
    if "#effective:" in entry:
        value = entry.split("#effective:", 1)[1].split()[0]
    return value


def verify_runtime_output_access(
    paths: AttemptAccessPaths, *, username: str = SERVICE_USER, runner=subprocess.run,
    deadline_monotonic=None,
) -> bool:
    """Prove each pre-created runtime output has effective service-account rw access."""
    selector = f"user:{username}"
    for output in paths.runtime_output_files:
        entry = _existing_acl_entry(
            Path(output), selector, runner=runner,
            deadline_monotonic=deadline_monotonic,
        )
        mask = _existing_acl_entry(
            Path(output), "mask", runner=runner,
            deadline_monotonic=deadline_monotonic,
        )
        if not _acl_permissions(entry).startswith("rw") or (
            mask is not None and not _acl_permissions(mask).startswith("rw")
        ):
            raise PrivilegeSeparationError(
                f"service account cannot open runtime output: {output}"
            )
    return True


def runtime_output_paths(configuration: dict, logs_dir: Path) -> tuple[Path, ...]:
    """Resolve every configured file output into the attempt-local log namespace."""
    root_path = Path(logs_dir)
    if root_path.is_symlink():
        raise PrivilegeSeparationError("runtime log directory is symlinked")
    root = root_path.resolve()
    outputs = configuration.get("outputs") if isinstance(configuration, dict) else None
    logging = configuration.get("logging", {}) if isinstance(configuration, dict) else {}
    logging_outputs = logging.get("outputs") if isinstance(logging, dict) else None
    if not isinstance(outputs, list) or (
        logging_outputs is not None and not isinstance(logging_outputs, list)
    ):
        raise PrivilegeSeparationError("effective YAML must configure runtime outputs")
    result: list[Path] = []
    for item in (*outputs, *(logging_outputs or ())):
        if not isinstance(item, dict):
            raise PrivilegeSeparationError("effective YAML contains an invalid output")
        for _name, options in item.items():
            if not isinstance(options, dict) or options.get("enabled", True) is False:
                continue
            for field in ("filename", "file"):
                raw = options.get(field)
                if raw is None:
                    continue
                if not isinstance(raw, str) or not raw.strip():
                    raise PrivilegeSeparationError("runtime output filename is invalid")
                relative = Path(raw)
                if relative.is_absolute() or ".." in relative.parts:
                    raise PrivilegeSeparationError("runtime output path escapes the attempt")
                path = root / relative
                _reject_symlink_components(path)
                resolved = path.resolve()
                if not resolved.is_relative_to(root) or _protected(resolved):
                    raise PrivilegeSeparationError("runtime output path escapes the attempt")
                if resolved not in result:
                    result.append(resolved)
    if not result:
        raise PrivilegeSeparationError("effective YAML has no enabled file outputs")
    return tuple(result)


def _validate_runtime_output_artifacts(
    logs_dir: Path, outputs: tuple[Path, ...],
) -> None:
    root = Path(logs_dir).resolve()
    allowed = set(outputs)
    for output in outputs:
        parent = output.parent
        while parent != root:
            if not parent.is_relative_to(root):
                raise PrivilegeSeparationError("runtime output directory is outside the attempt")
            allowed.add(parent)
            parent = parent.parent
    for candidate in root.rglob("*"):
        if candidate.is_symlink():
            raise PrivilegeSeparationError("runtime output namespace contains a symlink")
        if candidate.resolve() not in allowed:
            raise PrivilegeSeparationError("unexpected existing runtime output artifact")
    for output in outputs:
        if output.is_symlink() or (output.exists() and not output.is_file()):
            raise PrivilegeSeparationError("runtime output artifact is not a regular file")
        if output.exists() and output.stat().st_nlink != 1:
            raise PrivilegeSeparationError("runtime output hardlink is unsafe")


def prepare_runtime_output_files(configuration: dict, logs_dir: Path) -> tuple[Path, ...]:
    """Claim expected output files before startup, rejecting unsafe artifacts."""
    root = Path(logs_dir)
    if root.is_symlink() or not root.is_dir():
        raise PrivilegeSeparationError("runtime log directory is missing or symlinked")
    outputs = runtime_output_paths(configuration, root)
    _validate_runtime_output_artifacts(root, outputs)
    for output in outputs:
        output.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        if output.exists():
            continue
        try:
            fd = os.open(output, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        except OSError as exc:
            raise PrivilegeSeparationError("runtime output file could not be claimed") from exc
        else:
            os.close(fd)
    _validate_runtime_output_artifacts(root, outputs)
    return outputs


def remove_attempt_acls(
    paths: AttemptAccessPaths, *, username: str = SERVICE_USER, runner=subprocess.run,
    transaction: AclTransaction | None = None,
    deadline_monotonic=None,
) -> None:
    """Remove only ACL entries previously scoped to this attempt."""
    if transaction is None:
        raise PrivilegeSeparationError("ACL transaction is required for cleanup")
    if deadline_monotonic is not None:
        transaction.deadline_monotonic = deadline_monotonic
    transaction.rollback()


def atomic_replace_with_acl(
    path: Path, data: bytes, *, username: str = SERVICE_USER, runner=subprocess.run,
    transaction: AclTransaction | None = None,
    deadline_monotonic=None,
) -> None:
    """Atomically replace active.rules, then restore the child's read ACL."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    previous = _existing_acl_entry(
        path, f"user:{username}", runner=runner,
        deadline_monotonic=deadline_monotonic,
    ) if path.exists() else None
    fd, name = tempfile.mkstemp(prefix=".isolated-", dir=path.parent)
    try:
        with os.fdopen(fd, "wb") as output:
            output.write(data)
            output.flush()
            os.fsync(output.fileno())
        os.replace(name, path)
        _run_setfacl(
            ["setfacl", "-m", f"u:{username}:r--", str(path)], runner=runner,
            deadline_monotonic=deadline_monotonic,
        )
        if transaction is not None:
            transaction.add(path, f"user:{username}", previous)
    finally:
        Path(name).unlink(missing_ok=True)


def apply_active_rules_acl(
    path: Path, *, username: str = SERVICE_USER, runner=subprocess.run,
    deadline_monotonic=None,
) -> None:
    path = Path(path)
    if not path.is_file():
        raise PrivilegeSeparationError(f"active.rules is missing: {path}")
    _run_setfacl(
        ["setfacl", "-m", f"u:{username}:r--", str(path)], runner=runner,
        deadline_monotonic=deadline_monotonic,
    )


def ensure_root_owned_audit(path: Path) -> None:
    """Check persistent audit ownership/mode without changing either."""
    if not hasattr(os, "geteuid"):
        return
    require_root_operator()
    path = Path(path)
    parent = path.parent
    parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    parent_stat = parent.stat()
    if parent_stat.st_uid != 0 or parent_stat.st_mode & 0o077:
        raise PrivilegeSeparationError("persistent audit directory is not root-only")
    if path.exists():
        stat = path.stat()
        if stat.st_uid != 0 or stat.st_mode & 0o077:
            raise PrivilegeSeparationError("persistent audit is not root-owned and root-only")


def _reject_symlink_components(path: Path) -> None:
    for component in (Path(path), *Path(path).parents):
        if component.is_symlink():
            raise PrivilegeSeparationError("effective YAML reference is a symlink")


def _resolve_reference(raw: object, base: Path, allowed: Path) -> Path:
    if not isinstance(raw, str) or not raw.strip():
        raise PrivilegeSeparationError("effective YAML contains an invalid external reference")
    path = Path(raw)
    path = path if path.is_absolute() else Path(base) / path
    _reject_symlink_components(path)
    resolved = path.resolve()
    if _protected(resolved) or not resolved.is_relative_to(allowed):
        raise PrivilegeSeparationError("effective YAML reference escapes the isolated root")
    if not resolved.is_file():
        raise PrivilegeSeparationError("effective YAML reference is not a regular file")
    return resolved


def _resolve_reference_directory(raw: object, base: Path, allowed: Path) -> Path:
    if not isinstance(raw, str) or not raw.strip():
        raise PrivilegeSeparationError("effective YAML contains an invalid default rule path")
    path = Path(raw)
    path = path if path.is_absolute() else Path(base) / path
    _reject_symlink_components(path)
    resolved = path.resolve()
    if _protected(resolved) or not resolved.is_relative_to(allowed) or not resolved.is_dir():
        raise PrivilegeSeparationError("effective YAML default rule path is unsafe")
    return resolved


def _as_reference_list(configuration: dict, key: str) -> tuple[object, ...]:
    raw = configuration.get(key, ())
    if isinstance(raw, str):
        return (raw,)
    if raw is None:
        return ()
    if isinstance(raw, (list, tuple)):
        return tuple(raw)
    raise PrivilegeSeparationError(f"effective YAML {key} must be a string or list")


def referenced_configuration_files(
    configuration: dict, config_path: Path, *, allowed_root: Path | None = None,
) -> tuple[Path, ...]:
    """Resolve supported external dependencies, including nested YAML includes."""
    config_path = Path(config_path).resolve()
    allowed = Path(allowed_root).resolve() if allowed_root is not None else config_path.parent
    result: list[Path] = []
    active: set[Path] = set()
    visited: set[Path] = set()

    def visit(document: object, document_path: Path) -> None:
        if not isinstance(document, dict):
            raise PrivilegeSeparationError("effective YAML is not an object")
        if document_path in active:
            raise PrivilegeSeparationError("effective YAML include cycle is unsafe")
        if document_path in visited:
            return
        active.add(document_path)
        try:
            for key in ("classification-file", "reference-config-file", "threshold-file"):
                if document.get(key):
                    reference = _resolve_reference(document[key], document_path.parent, allowed)
                    if reference not in result:
                        result.append(reference)

            includes = []
            for key in ("include", "includes"):
                includes.extend(_as_reference_list(document, key))
            for raw in includes:
                reference = _resolve_reference(raw, document_path.parent, allowed)
                if reference not in result:
                    result.append(reference)
                try:
                    nested = yaml.safe_load(reference.read_text(encoding="utf-8"))
                except (OSError, UnicodeError, yaml.YAMLError) as exc:
                    raise PrivilegeSeparationError("nested YAML include is unreadable") from exc
                visit(nested, reference)

            rule_values = _as_reference_list(document, "rule-files")
            non_active_rules = [item for item in rule_values if item != "active.rules"]
            if non_active_rules:
                default_rule_path = _resolve_reference_directory(
                    document.get("default-rule-path", document_path.parent),
                    document_path.parent, allowed,
                )
                for raw in non_active_rules:
                    reference = _resolve_reference(raw, default_rule_path, allowed)
                    if reference not in result:
                        result.append(reference)
        finally:
            active.remove(document_path)
            visited.add(document_path)

    visit(configuration, config_path)
    return tuple(result)


def confine_configuration_references(
    configuration: dict, source_config: Path, *, attempt_root: Path, allowed_root: Path,
    materialize: bool = True, return_dependencies: bool = False,
    return_materialized_inventory: bool = False,
):
    """Plan or copy approved dependencies and rewrite YAML references."""
    import copy

    source_config = Path(source_config).resolve()
    allowed_root = Path(allowed_root).resolve()
    attempt_root = Path(attempt_root).resolve()
    if _protected(attempt_root):
        raise PrivilegeSeparationError("attempt-local reference path is protected")
    mapping: dict[Path, Path] = {}
    materialized_inventory: list[dict[str, str]] = []
    yaml_rewritten: set[Path] = set()
    active: set[Path] = set()

    def destination_for(source: Path) -> Path:
        try:
            relative = source.relative_to(allowed_root)
        except ValueError as exc:
            raise PrivilegeSeparationError("effective YAML reference escapes the isolated root") from exc
        return attempt_root / "references" / relative

    def relative_to_destination(path: Path, destination_parent: Path) -> str:
        return os.path.relpath(path, destination_parent).replace(os.sep, "/")

    def copy_dependency(source: Path, *, yaml_required: bool) -> Path:
        if source in mapping:
            if yaml_required and source not in yaml_rewritten:
                raise PrivilegeSeparationError("dependency is used as both YAML and opaque data")
            return mapping[source]
        if source in active:
            raise PrivilegeSeparationError("effective YAML include cycle is unsafe")
        destination = destination_for(source)
        if materialize and (destination.exists() or destination.is_symlink()):
            raise PrivilegeSeparationError("attempt-local reference would overwrite an artifact")
        active.add(source)
        try:
            if yaml_required:
                try:
                    source_bytes = source.read_bytes()
                    document = yaml.safe_load(source_bytes.decode("utf-8"))
                except (OSError, UnicodeError, yaml.YAMLError) as exc:
                    raise PrivilegeSeparationError("nested YAML include is unreadable") from exc
                rewritten = rewrite_document(document, source, destination)
                materialized_bytes = yaml.safe_dump(
                    rewritten, sort_keys=False,
                ).encode("utf-8")
                if materialize:
                    destination.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
                    with destination.open("xb") as output:
                        output.write(materialized_bytes)
                source_digest = hashlib.sha256(source_bytes).hexdigest()
                materialized_digest = hashlib.sha256(materialized_bytes).hexdigest()
                yaml_rewritten.add(source)
            else:
                source_digest_builder = hashlib.sha256()
                if materialize:
                    destination.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
                    with source.open("rb") as input_file, destination.open("xb") as output_file:
                        for block in iter(lambda: input_file.read(1024 * 1024), b""):
                            source_digest_builder.update(block)
                            output_file.write(block)
                else:
                    with source.open("rb") as input_file:
                        for block in iter(lambda: input_file.read(1024 * 1024), b""):
                            source_digest_builder.update(block)
                source_digest = source_digest_builder.hexdigest()
                materialized_digest = source_digest
        finally:
            active.remove(source)
        mapping[source] = destination
        materialized_inventory.append({
            "source_path": str(source),
            "source_sha256": source_digest,
            "materialized_path": str(destination),
            "materialized_sha256": materialized_digest,
        })
        return destination

    def rewrite_value(value: object, base: Path, destination_parent: Path, *, yaml_required=False) -> str:
        source = _resolve_reference(value, base, allowed_root)
        destination = copy_dependency(source, yaml_required=yaml_required)
        return relative_to_destination(destination, destination_parent)

    def rewrite_document(document: object, source: Path, destination: Path) -> dict:
        if not isinstance(document, dict):
            raise PrivilegeSeparationError("nested YAML include is not an object")
        rewritten = copy.deepcopy(document)
        for key in ("classification-file", "reference-config-file", "threshold-file"):
            if rewritten.get(key):
                rewritten[key] = rewrite_value(
                    rewritten[key], source.parent, destination.parent,
                )
        for key in ("include", "includes"):
            raw = rewritten.get(key)
            if isinstance(raw, str):
                rewritten[key] = rewrite_value(
                    raw, source.parent, destination.parent, yaml_required=True,
                )
            elif isinstance(raw, list):
                rewritten[key] = [
                    rewrite_value(item, source.parent, destination.parent, yaml_required=True)
                    for item in raw
                ]
            elif raw is not None:
                raise PrivilegeSeparationError(f"effective YAML {key} must be a string or list")

        raw_rules = rewritten.get("rule-files")
        if raw_rules is not None:
            rule_values = list(_as_reference_list(document, "rule-files"))
            non_active_rules = [item for item in rule_values if item != "active.rules"]
            if non_active_rules:
                default_rule_path = _resolve_reference_directory(
                    document.get("default-rule-path", source.parent),
                    source.parent, allowed_root,
                )
                destination_default = attempt_root / "references" / default_rule_path.relative_to(allowed_root)
                if materialize:
                    destination_default.mkdir(mode=0o700, parents=True, exist_ok=True)
                for index, item in enumerate(rule_values):
                    if item != "active.rules":
                        rule_values[index] = rewrite_value(
                            item, default_rule_path, destination_default,
                        )
                rewritten["default-rule-path"] = relative_to_destination(
                    destination_default, destination.parent,
                )
            rewritten["rule-files"] = rule_values[0] if isinstance(raw_rules, str) else rule_values
        return rewritten

    active.add(source_config)
    try:
        confined = rewrite_document(configuration, source_config, attempt_root / "suricata.yaml")
    finally:
        active.remove(source_config)
    dependencies = tuple(mapping.values())
    if return_materialized_inventory:
        inventory = tuple(materialized_inventory)
        if return_dependencies:
            return confined, dependencies, inventory
        return confined, inventory
    return (confined, dependencies) if return_dependencies else confined


_STATUS_VALUE = re.compile(r"^(Uid|Gid|Groups|State|CapEff):[ \t]*(.*)$")


def _identity_parse_error(message: str, values: dict[str, str]) -> PrivilegeSeparationError:
    error = PrivilegeSeparationError(message)
    error.observed_fields = {
        "state": values.get("State", ""),
        "uid_fields": values.get("Uid", ""),
        "gid_fields": values.get("Gid", ""),
        "supplementary_groups": values.get("Groups", ""),
        "cap_eff": values.get("CapEff", ""),
    }
    return error


def parse_proc_status(status_text: str) -> ProcIdentity:
    values: dict[str, str] = {}
    for line in str(status_text).splitlines():
        match = _STATUS_VALUE.match(line)
        if match:
            field = match.group(1)
            if field in values:
                raise _identity_parse_error(
                    f"duplicate Suricata /proc identity field: {field}", values,
                )
            values[field] = match.group(2).strip()
    if not {"Uid", "Gid", "Groups", "State"}.issubset(values):
        raise _identity_parse_error(
            "Suricata process identity fields are incomplete or unsafe", values,
        )
    try:
        uids = tuple(int(value) for value in values["Uid"].split())
        gids = tuple(int(value) for value in values["Gid"].split())
        groups = tuple(int(value) for value in values["Groups"].split())
    except (KeyError, ValueError) as exc:
        raise _identity_parse_error("unable to parse Suricata /proc identity", values) from exc
    state = values["State"].strip()
    if len(uids) != 4 or len(gids) != 4 or not state or state[0] in {"Z", "X"}:
        raise _identity_parse_error(
            "Suricata process identity fields are incomplete or unsafe", values,
        )
    return ProcIdentity(uids, gids, groups, state, values.get("CapEff", ""))


def verify_proc_identity_text(status_text: str) -> ProcIdentity:
    identity = parse_proc_status(status_text)
    if not identity.is_expected():
        raise PrivilegeSeparationError("Suricata process identity or supplementary root group is unsafe")
    return identity


def read_process_identity(pid: int, *, proc_root: Path = Path("/proc")) -> ProcIdentity:
    if pid <= 0:
        raise PrivilegeSeparationError("invalid Suricata PID")
    try:
        status_text = (Path(proc_root) / str(pid) / "status").read_text(encoding="utf-8")
    except (OSError, UnicodeError) as exc:
        raise PrivilegeSeparationError("Suricata /proc status is unavailable") from exc
    identity = parse_proc_status(status_text)
    try:
        os.kill(pid, 0)
    except (OSError, ProcessLookupError) as exc:
        raise PrivilegeSeparationError("Suricata process is not alive") from exc
    return identity


def verify_process_identity(
    pid: int, *, proc_root: Path = Path("/proc"), expected_uid: int = SERVICE_UID,
    expected_gid: int = SERVICE_GID,
) -> ProcIdentity:
    if pid <= 0:
        raise PrivilegeSeparationError("invalid Suricata PID")
    identity = read_process_identity(pid, proc_root=proc_root)
    if not identity.is_expected(expected_uid, expected_gid):
        raise PrivilegeSeparationError("Suricata process identity mismatch")
    return identity


def verify_attempt_socket_path(path: Path, attempt_root: Path) -> None:
    path = Path(path)
    root = Path(attempt_root).resolve()
    if path.is_symlink() or path.resolve().parent != (root / "runtime").resolve():
        raise PrivilegeSeparationError("Suricata control socket is outside the expected attempt")
    if path.exists() and not stat.S_ISSOCK(path.stat().st_mode):
        raise PrivilegeSeparationError("Suricata control path is not a UNIX socket")
