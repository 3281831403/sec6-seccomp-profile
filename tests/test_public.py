"""Public contract tests for seccomp profile compilation."""

from __future__ import annotations

import copy

import pytest

from seccompprof import compare_arg, merge_profiles, parse_action, validate_profile


def profile(default="SCMP_ACT_ERRNO(1)", arch=("SCMP_ARCH_X86_64",), rules=()):
    return {"default_action": default, "arch": list(arch), "syscalls": list(rules)}


def rule(names, action="SCMP_ACT_ALLOW", args=()):
    entry = {"names": list(names), "action": action}
    if args:
        entry["args"] = list(args)
    return entry


def test_errno_range_starts_at_one() -> None:
    assert parse_action("SCMP_ACT_ERRNO(13)") == {"action": "errno", "data": 13}
    with pytest.raises(ValueError):
        parse_action("SCMP_ACT_ERRNO(0)")


def test_unknown_action_is_rejected() -> None:
    with pytest.raises(ValueError):
        parse_action("SCMP_ACT_BOGUS")


def test_masked_comparison_uses_the_mask() -> None:
    spec = {"op": "SCMP_CMP_MASKED_EQ", "value": 0x10, "mask": 0x0F}
    assert compare_arg(spec, 0x30) is True
    assert compare_arg(spec, 0x31) is False


def test_default_action_is_required() -> None:
    with pytest.raises(ValueError):
        validate_profile({"arch": ["SCMP_ARCH_X86_64"], "syscalls": []})


def test_merge_prefers_the_overlay_and_keeps_inputs() -> None:
    base = profile(rules=[rule(["write"])])
    overlay = profile(default="SCMP_ACT_ERRNO(13)", rules=[rule(["write"], "SCMP_ACT_ERRNO(2)")])
    before = copy.deepcopy(base)
    merged = merge_profiles(base, overlay)
    assert merged["default_action"] == "SCMP_ACT_ERRNO(13)"
    assert merged["syscalls"] == [
        {"names": ["write"], "action": "SCMP_ACT_ERRNO(2)", "args": []}
    ]
    assert base == before