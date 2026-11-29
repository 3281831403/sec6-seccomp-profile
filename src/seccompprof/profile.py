"""seccomp filter profile compilation and argument comparisons.

Profiles are shipped as JSON by build systems.  Actions, architectures and
syscall names are validated before compilation, argument comparisons follow the
seccomp unsigned 64 bit semantics, and merging never modifies its inputs.
"""

from __future__ import annotations

import re

ARCHES = {
    "SCMP_ARCH_X86",
    "SCMP_ARCH_X86_64",
    "SCMP_ARCH_X32",
    "SCMP_ARCH_AARCH64",
    "SCMP_ARCH_ARM",
}

ACTIONS = {
    "SCMP_ACT_KILL": "kill",
    "SCMP_ACT_KILL_PROCESS": "kill_process",
    "SCMP_ACT_TRAP": "trap",
    "SCMP_ACT_ERRNO": "errno",
    "SCMP_ACT_LOG": "log",
    "SCMP_ACT_ALLOW": "allow",
    "SCMP_ACT_NOTIFY": "notify",
}

COMPARISONS = {
    "SCMP_CMP_EQ": lambda left, right: left == right,
    "SCMP_CMP_NE": lambda left, right: left != right,
    "SCMP_CMP_LT": lambda left, right: left < right,
    "SCMP_CMP_LE": lambda left, right: left <= right,
    "SCMP_CMP_GT": lambda left, right: left > right,
    "SCMP_CMP_GE": lambda left, right: left >= right,
}

_NAME_RE = re.compile(r"[a-z][a-z0-9_]*\Z")
_U64 = 0xFFFFFFFFFFFFFFFF


def action_name(kind, data=None):
    """Render an action kind back into its canonical SCMP spelling."""
    reverse = {value: key for key, value in ACTIONS.items()}
    if kind not in reverse:
        raise ValueError("unknown action kind")
    if kind == "errno":
        if not isinstance(data, int) or isinstance(data, bool) or not 1 <= data <= 4095:
            raise ValueError("errno value out of range")
        return "%s(%d)" % (reverse[kind], data)
    if data is not None:
        raise ValueError("this action takes no value")
    return reverse[kind]


def parse_action(value):
    """Return the normalized action of an SCMP_ACT string."""
    if not isinstance(value, str) or not value:
        raise ValueError("action must be a non-empty string")
    name, separator, rest = value.strip().partition("(")
    if name not in ACTIONS:
        raise ValueError("unknown action")
    kind = ACTIONS[name]
    if not separator:
        if kind == "errno":
            raise ValueError("errno action needs a value")
        return {"action": kind, "data": None}
    if not rest.endswith(")"):
        raise ValueError("malformed action value")
    data_text = rest[:-1].strip()
    if kind != "errno":
        raise ValueError("this action takes no value")
    if not data_text.isdigit():
        raise ValueError("errno must be decimal")
    data = int(data_text)
    if not 1 <= data <= 4095:
        raise ValueError("errno out of range")
    return {"action": "errno", "data": data}


def compare_arg(spec, value):
    """Evaluate one seccomp argument comparison with unsigned semantics."""
    if not isinstance(spec, dict):
        raise ValueError("comparison must be a mapping")
    op = spec.get("op")
    if op not in COMPARISONS and op != "SCMP_CMP_MASKED_EQ":
        raise ValueError("unknown comparison operator")
    target = spec.get("value")
    if not isinstance(target, int) or isinstance(target, bool):
        raise ValueError("comparison value must be an integer")
    if not 0 <= target <= _U64:
        raise ValueError("comparison value out of range")
    if not isinstance(value, int) or isinstance(value, bool):
        raise ValueError("argument value must be an integer")
    if not 0 <= value <= _U64:
        raise ValueError("argument value out of range")
    if op == "SCMP_CMP_MASKED_EQ":
        mask = spec.get("mask")
        if not isinstance(mask, int) or isinstance(mask, bool) or not 0 <= mask <= _U64:
            raise ValueError("mask out of range")
        return (value & mask) == (target & mask)
    return COMPARISONS[op](value, target)


def _normalize_arg(arg):
    if not isinstance(arg, dict):
        raise ValueError("argument rule must be a mapping")
    index = arg.get("index")
    if not isinstance(index, int) or isinstance(index, bool) or not 0 <= index <= 5:
        raise ValueError("argument index out of range")
    op = arg.get("op")
    if op not in COMPARISONS and op != "SCMP_CMP_MASKED_EQ":
        raise ValueError("unknown comparison operator")
    value = arg.get("value")
    if not isinstance(value, int) or isinstance(value, bool) or not 0 <= value <= _U64:
        raise ValueError("comparison value out of range")
    rule = {"index": index, "op": op, "value": value}
    if op == "SCMP_CMP_MASKED_EQ":
        mask = arg.get("mask")
        if not isinstance(mask, int) or isinstance(mask, bool) or not 0 <= mask <= _U64:
            raise ValueError("mask out of range")
        rule["mask"] = mask
    return rule


def validate_profile(profile):
    """Return a normalized profile or raise ValueError."""
    if not isinstance(profile, dict):
        raise ValueError("profile must be a mapping")
    if "default_action" not in profile:
        raise ValueError("default action is required")
    default = parse_action(profile["default_action"])
    arch = profile.get("arch")
    if not isinstance(arch, (list, tuple)) or not arch:
        raise ValueError("at least one architecture is required")
    for name in arch:
        if name not in ARCHES:
            raise ValueError("unknown architecture")
    rules = profile.get("syscalls", [])
    if not isinstance(rules, (list, tuple)):
        raise ValueError("syscalls must be a sequence")
    seen = set()
    normalized = []
    for rule in rules:
        if not isinstance(rule, dict):
            raise ValueError("syscall rule must be a mapping")
        names = rule.get("names")
        if not isinstance(names, (list, tuple)) or not names:
            raise ValueError("syscall rule needs names")
        cleaned = []
        for name in names:
            if not isinstance(name, str) or not _NAME_RE.match(name):
                raise ValueError("bad syscall name")
            if name in seen:
                raise ValueError("duplicate syscall")
            seen.add(name)
            cleaned.append(name)
        if "action" not in rule:
            raise ValueError("syscall rule needs an action")
        action = parse_action(rule["action"])
        args = rule.get("args", [])
        if not isinstance(args, (list, tuple)):
            raise ValueError("args must be a sequence")
        normalized.append(
            {
                "names": cleaned,
                "action": action,
                "args": [_normalize_arg(arg) for arg in args],
            }
        )
    return {"default_action": default, "arch": list(arch), "syscalls": normalized}


def compile_profile(profile):
    """Compile a profile into a sorted, canonical mapping."""
    data = validate_profile(profile)
    syscalls = []
    for rule in data["syscalls"]:
        syscalls.append(
            {
                "names": sorted(rule["names"]),
                "action": action_name(rule["action"]["action"], rule["action"]["data"]),
                "args": sorted(rule["args"], key=lambda arg: arg["index"]),
            }
        )
    syscalls.sort(key=lambda rule: rule["names"][0])
    return {
        "default_action": action_name(
            data["default_action"]["action"], data["default_action"]["data"]
        ),
        "arch": sorted(set(data["arch"])),
        "syscalls": syscalls,
    }


def merge_profiles(base, overlay):
    """Return a merged profile where the overlay wins without mutating inputs."""
    left = compile_profile(base)
    right = compile_profile(overlay)
    by_name = {}
    for rule in left["syscalls"]:
        for name in rule["names"]:
            by_name[name] = {"action": rule["action"], "args": rule["args"]}
    for rule in right["syscalls"]:
        for name in rule["names"]:
            by_name[name] = {"action": rule["action"], "args": rule["args"]}
    syscalls = [
        {"names": [name], "action": by_name[name]["action"], "args": by_name[name]["args"]}
        for name in sorted(by_name)
    ]
    return {
        "default_action": right["default_action"],
        "arch": sorted(set(left["arch"]) | set(right["arch"])),
        "syscalls": syscalls,
    }
