#!/usr/bin/env python3
"""Machine-readable bridge between AI Exit Guard and the vendored Antigravity patcher.

Usage:
    bridge.py <status|patch|restore> <patcher.py>
    bridge.py <status|patch|restore> <target-or-auto> <patcher.py>

The patcher is the MIT-licensed QNIX-Dev eligibility patcher (see
LICENSE.antigravity-patcher). This bridge discovers all installed Antigravity
components (manager, ide, cli, extension), runs status/patch/restore across
them, and emits one JSON line:

    {"state": "patched"|"partial"|"unpatched"|"unsupported"|"missing"|"unknown"|"error",
     "rc": 0, "path": "...", "version": "...", "detail": "...",
     "targets": [{"id": "manager", "name": "Manager", "state": "patched", ...}]}

It never raises: every failure is reported in the JSON object.
"""
from __future__ import annotations

import contextlib
import importlib.util
import io
import json
import os
import plistlib
import shlex
import sys


TARGET_ORDER = ("manager", "ide", "cli", "extension")
TARGET_LABELS = {
    "manager": "Manager",
    "ide": "IDE",
    "cli": "CLI",
    "extension": "Extension",
}
TARGET_ENV = {
    "manager": "AI_GUARD_ANTIGRAVITY_MANAGER",
    "ide": "AI_GUARD_ANTIGRAVITY_IDE",
    "cli": "AI_GUARD_ANTIGRAVITY_CLI",
    "extension": "AI_GUARD_ANTIGRAVITY_EXTENSION",
}


def load(path):
    spec = importlib.util.spec_from_file_location("antigravity_patcher", path)
    if spec is None or spec.loader is None:
        raise RuntimeError("patcher module not loadable")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def unwrap_cli_wrapper(path):
    """Follow small shell wrappers (e.g. Homebrew bin/agy) to the real binary."""
    try:
        size = os.path.getsize(path)
        if size == 0 or size > 16384:
            return path
        with open(path, "rb") as f:
            raw = f.read(size)
        if not raw.startswith(b"#!"):
            return path
        text = raw.decode("utf-8", errors="ignore")
    except OSError:
        return path

    # Match `exec "/path/to/agy" "$@"` or similar shell exec lines.
    for line in reversed(text.splitlines()):
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if stripped.startswith("exec "):
            try:
                tokens = shlex.split(stripped[5:])
            except ValueError:
                tokens = stripped[5:].split()
            for tok in tokens:
                if tok.startswith("-") or tok in ("--", "$@", "$*"):
                    continue
                candidate = os.path.expandvars(os.path.expanduser(tok))
                if not os.path.isabs(candidate):
                    candidate = os.path.normpath(os.path.join(os.path.dirname(path), candidate))
                if os.path.isfile(candidate) and os.path.realpath(candidate) != os.path.realpath(path):
                    return candidate
            break
    return path


def resolve_targets(module, target_arg=""):
    """Return ordered list of (target_id, path) for installed targets."""
    available = [t for t in TARGET_ORDER if t in getattr(module, "SPEC", {})]
    if not available:
        available = list(getattr(module, "TARGETS", TARGET_ORDER))

    # Explicit per-target overrides isolate discovery (useful for tests & custom setups).
    explicit = {}
    for t in available:
        env_key = TARGET_ENV.get(t)
        if env_key:
            val = os.environ.get(env_key, "").strip()
            if val:
                explicit[t] = val
    if explicit:
        return [(t, explicit[t]) for t in available if t in explicit and os.path.isfile(explicit[t])]

    # Legacy single-app / single-file override.
    override = target_arg.strip() if target_arg and target_arg.strip() not in ("auto", "-") else ""
    if not override:
        override = os.environ.get("AI_GUARD_ANTIGRAVITY_APP", "").strip()
    if override:
        found = []
        if os.path.isdir(override):
            candidates = [
                ("manager", os.path.join(override, "Contents", "Resources", "bin", "language_server")),
                ("manager", os.path.join(override, "resources", "bin", "language_server")),
                ("ide", os.path.join(override, "Contents", "Resources", "app", "out", "main.js")),
                ("ide", os.path.join(override, "resources", "app", "out", "main.js")),
            ]
            seen_t = set()
            for t, p in candidates:
                if t in seen_t or t not in available:
                    continue
                if os.path.isfile(p):
                    found.append((t, p))
                    seen_t.add(t)
            return found
        if os.path.isfile(override):
            base = os.path.basename(override).lower()
            if base == "main.js":
                return [("ide", override)]
            if base in ("agy", "agy.exe"):
                return [("cli", override)]
            return [("manager", override)]
        return []

    found = []
    for t in available:
        path = module.resolve(t, None)
        if not path or not os.path.isfile(path):
            continue
        if t == "cli":
            path = unwrap_cli_wrapper(path)
        found.append((t, path))
    return found


def target_version(module, path):
    app = None
    if hasattr(module, "_mac_app_bundle"):
        try:
            app = module._mac_app_bundle(path)
        except Exception:
            app = None
    if app:
        plist_path = os.path.join(app, "Contents", "Info.plist")
        try:
            with open(plist_path, "rb") as f:
                ver = plistlib.load(f).get("CFBundleShortVersionString", "")
                if isinstance(ver, str) and ver.strip():
                    return ver.strip()
        except Exception:
            pass
    return ""


def inspect_target(module, target, path):
    """Classify a single target as patched/unpatched/unsupported/error."""
    sig_not_found = getattr(module, "SignatureNotFound", LookupError)
    sig_ambiguous = getattr(module, "SignatureAmbiguous", LookupError)
    try:
        if target == "ide" and hasattr(module, "_ide_gate_state") and hasattr(module, "mapped"):
            with module.mapped(path) as data:
                return module._ide_gate_state(data), ""
        gate_attr = {
            "manager": "MANAGER_GATE",
            "cli": "CLI_GATE",
            "extension": "EXTENSION_GATE",
        }.get(target)
        if gate_attr and hasattr(module, gate_attr) and hasattr(module, "executable_info") and hasattr(module, "mapped"):
            gate = getattr(module, gate_attr)
            ranges, arch = module.executable_info(path)
            with module.mapped(path) as data:
                state, _, _ = gate.resolve(data, ranges, arch)
                return state, ""
        # Fallback for future upstream layouts.
        st = module.SPEC[target]["status"](path)[0]
        return ("unsupported" if st == "unknown" else st), ""
    except sig_ambiguous as exc:
        return "error", str(exc)
    except sig_not_found as exc:
        return "unsupported", str(exc)
    except ValueError as exc:
        return "unsupported", str(exc)
    except OSError as exc:
        return "error", str(exc)
    except Exception as exc:  # noqa: BLE001
        return "error", str(exc)


def scan_all(module, resolved):
    items = []
    for t, path in resolved:
        state, detail = inspect_target(module, t, path)
        items.append({
            "id": t,
            "name": TARGET_LABELS.get(t, t),
            "state": state,
            "path": path,
            "version": target_version(module, path),
            "detail": detail,
        })
    return items


def aggregate_state(items):
    if not items:
        return "missing"
    states = [item["state"] for item in items]
    has_patched = "patched" in states
    has_unpatched = "unpatched" in states
    has_error = any(s in ("error", "unknown") for s in states)
    if has_patched and has_unpatched:
        return "partial"
    if has_unpatched:
        return "unpatched"
    if has_patched:
        return "patched"
    if has_error:
        return "error"
    return "unsupported"


def pick_primary(items):
    version = ""
    path = ""
    for item in items:
        if not path and item.get("path"):
            path = item["path"]
        if not version and item.get("version"):
            version = item["version"]
    return path, version


def cleanup_ide_caches(module):
    if hasattr(module, "_ide_cache_dirs") and hasattr(module, "rmtree_quiet"):
        try:
            for cache_dir in module._ide_cache_dirs():
                module.rmtree_quiet(cache_dir)
        except Exception:
            pass


def main(argv):
    if len(argv) == 2:
        action, patcher = argv
        target_arg = "auto"
    elif len(argv) == 3:
        action, target_arg, patcher = argv
    else:
        print(json.dumps({"state": "error", "rc": 2, "detail": "usage: bridge.py action [target] patcher"}))
        return 0

    log = io.StringIO()
    state = "unknown"
    rc = 0
    items = []
    primary_path = ""
    primary_version = ""

    try:
        module = load(patcher)
        resolved = resolve_targets(module, target_arg)
        if not resolved:
            print(json.dumps({"state": "missing", "rc": 0, "detail": "", "targets": []}))
            return 0

        overrides = {t: p for t, p in resolved}
        with contextlib.redirect_stdout(log), contextlib.redirect_stderr(log):
            items = scan_all(module, resolved)

            if action == "status":
                state = aggregate_state(items)
                rc = 0 if state != "error" else 1

            elif action == "patch":
                to_patch = [item["id"] for item in items if item["state"] == "unpatched"]
                if to_patch:
                    rc = module.run("patch", to_patch, overrides, macos_disable_library_validation=True)
                    items = scan_all(module, resolved)
                    after_by_id = {item["id"]: item["state"] for item in items}
                    if any(after_by_id.get(t) != "patched" for t in to_patch):
                        rc = 1
                else:
                    state_now = aggregate_state(items)
                    rc = 1 if state_now == "error" else 0
                state = aggregate_state(items)

            elif action == "restore":
                to_restore = [item["id"] for item in items if item["state"] == "patched"]
                if to_restore:
                    touched_apps = []
                    for t in to_restore:
                        if hasattr(module, "_mac_app_bundle"):
                            app = module._mac_app_bundle(overrides[t])
                            if app and app not in touched_apps:
                                touched_apps.append(app)
                    rc = module.run("restore", to_restore, overrides)
                    items = scan_all(module, resolved)
                    after_by_id = {item["id"]: item["state"] for item in items}

                    # Drop *.agybak files inside macOS .app bundles once restored so
                    # unsealed backup files do not break the restored Google seal.
                    bak_ext = getattr(module, "BAK", ".agybak")
                    for t in to_restore:
                        if after_by_id.get(t) == "unpatched":
                            if t == "ide":
                                cleanup_ide_caches(module)
                            path = overrides[t]
                            app = module._mac_app_bundle(path) if hasattr(module, "_mac_app_bundle") else None
                            if app:
                                backup = path + bak_ext
                                if os.path.exists(backup):
                                    try:
                                        os.remove(backup)
                                    except OSError:
                                        pass

                    # Re-apply original bundle signature once backups inside the bundle are gone.
                    sig_ok = True
                    for app in touched_apps:
                        try:
                            if hasattr(module, "_mac_is_isolated_profile") and module._mac_is_isolated_profile(app):
                                continue
                            remaining = []
                            if hasattr(module, "_mac_bundle_patch_states"):
                                bundle_states = module._mac_bundle_patch_states(app)
                                remaining = [t for t, (st, _) in bundle_states.items() if st == "patched"]
                            if not remaining and hasattr(module, "_mac_restore_bundle_signature"):
                                module._mac_restore_bundle_signature(app)
                        except Exception as exc:  # noqa: BLE001
                            sig_ok = False
                            log.write("\n" + str(exc))

                    items = scan_all(module, resolved)
                    after_by_id = {item["id"]: item["state"] for item in items}
                    if any(after_by_id.get(t) != "unpatched" for t in to_restore) or not sig_ok:
                        rc = 1
                    else:
                        rc = 0
                else:
                    state_now = aggregate_state(items)
                    rc = 1 if state_now == "error" else 0
                state = aggregate_state(items)

            else:
                raise ValueError("unknown action: " + action)

        primary_path, primary_version = pick_primary(items)
    except Exception as exc:  # noqa: BLE001 - the app needs a report, not a traceback
        rc = 1
        log.write("\n" + str(exc))

    detail = " ".join(line.strip() for line in log.getvalue().splitlines() if line.strip())
    if not detail and items:
        errs = [f"{item['name']}: {item['detail']}" for item in items if item.get("detail") and item["state"] in ("error", "unsupported")]
        if errs:
            detail = "; ".join(errs)
    if len(detail) > 600:
        detail = detail[-600:]
    print(json.dumps({
        "state": state,
        "rc": rc,
        "path": primary_path,
        "version": primary_version,
        "detail": detail,
        "targets": items,
    }))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
