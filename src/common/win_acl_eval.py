"""Pure NTFS icacls principal evaluation helpers for common.win_acl.

Python 3.9+ standard library only.
"""
from __future__ import annotations

import os
from typing import FrozenSet, List, Mapping, Optional, Sequence, Set, Tuple


def build_allowed_principals(
    base_allowed: FrozenSet[str],
    sid: Optional[str],
    acct: Optional[str],
) -> Set[str]:
    """Assemble the set of allowed lowercase principal names/SIDs for icacls checks."""
    allowed: Set[str] = set(base_allowed)
    if sid:
        sid_low = sid.strip().lower()
        allowed.add(sid_low)
        allowed.add("*" + sid_low)
    if acct:
        acct_low = acct.strip().lower()
        allowed.add(acct_low)
        if "\\" in acct_low:
            allowed.add(acct_low.split("\\", 1)[1])
    env_user = os.environ.get("USERNAME", "").strip().lower()
    env_domain = os.environ.get("USERDOMAIN", "").strip().lower()
    if env_user:
        allowed.add(env_user)
        if env_domain:
            allowed.add(f"{env_domain}\\{env_user}")
    return allowed


def evaluate_icacls_entries(
    entries: Sequence[Tuple[str, str]],
    label: str,
    *,
    allowed_principals: Set[str],
    broad_principals: FrozenSet[str],
    broad_sids: FrozenSet[str],
    allowed_system_sids: FrozenSet[str],
    sid_lookup: Mapping[str, str],
    current_sid: Optional[str],
) -> List[str]:
    """Evaluate parsed icacls (principal, rights) entries and return any ACL issues."""
    issues: List[str] = []
    norm_sid = (current_sid or "").strip().lower()
    for principal, rights in entries:
        if "(deny)" in rights.lower():
            continue
        p_low = principal.strip().lower()
        mapped_sid = sid_lookup.get(p_low)
        if mapped_sid is None and "\\" in p_low:
            mapped_sid = sid_lookup.get(p_low.split("\\", 1)[1])
        if mapped_sid is not None:
            if mapped_sid in broad_sids:
                issues.append(f"{label} grants {rights} to broad principal {principal!r}")
            elif mapped_sid not in allowed_system_sids and mapped_sid != norm_sid:
                issues.append(f"{label} grants {rights} to unexpected account {principal!r}")
            continue
        if p_low in broad_principals:
            issues.append(f"{label} grants {rights} to broad principal {principal!r}")
        elif p_low not in allowed_principals:
            issues.append(f"{label} grants {rights} to unexpected account {principal!r}")
    return issues
