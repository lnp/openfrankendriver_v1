import argparse
import json
import os
import re


def read_inf_text(path):
    """Read an INF file with automatic BOM/encoding detection and return (text, encoding)."""
    with open(path, "rb") as f:
        raw = f.read()

    if raw.startswith(b"\xff\xfe") or raw.startswith(b"\xfe\xff"):
        return raw.decode("utf-16"), "utf-16"
    if raw.startswith(b"\xef\xbb\xbf"):
        return raw.decode("utf-8-sig"), "utf-8-sig"
    if len(raw) >= 4 and raw[1:min(len(raw), 400):2].count(0) > 20:
        return raw.decode("utf-16-le"), "utf-16-le"
    try:
        return raw.decode("utf-8"), "utf-8"
    except UnicodeDecodeError:
        return raw.decode("latin1"), "latin1"


def write_inf_text(path, text, encoding):
    """Write an INF file back preserving its original encoding and line endings."""
    with open(path, "w", encoding=encoding, newline="") as f:
        f.write(text)


def strip_inf_comment(line):
    """Strip ';' comments outside double quotes."""
    in_quotes = False
    for idx, ch in enumerate(line):
        if ch == '"':
            in_quotes = not in_quotes
        elif ch == ";" and not in_quotes:
            return line[:idx]
    return line


def _parse_section_header(line):
    """Return section name if line is '[Section]' (with optional '; comment'), else None."""
    cleaned = strip_inf_comment(line).strip()
    if cleaned.startswith("[") and cleaned.endswith("]") and len(cleaned) >= 2:
        return cleaned[1:-1].strip()
    return None


def iter_logical_lines(raw_lines):
    """Yield (logical_text, raw_indices) joining INF backslash line continuations."""
    buf = []
    indices = []
    for idx, raw in enumerate(raw_lines):
        code = strip_inf_comment(raw).strip()
        if not code and not buf:
            continue
        if code.endswith("\\"):
            buf.append(code[:-1].rstrip())
            indices.append(idx)
            continue
        buf.append(code)
        indices.append(idx)
        joined = " ".join(part for part in buf if part).strip()
        if joined:
            yield joined, indices
        buf = []
        indices = []
    if buf:
        joined = " ".join(part for part in buf if part).strip()
        if joined:
            yield joined, indices


def _parse_inf_ordered_sections(lines):
    """Split INF lines in one pass into (preamble, ordered_sections, sections_map)."""
    preamble = []
    ordered_sections = []
    sections = {}
    cur_header = None
    cur_name = None
    cur_body = []
    for line in lines:
        sec = _parse_section_header(line)
        if sec is not None:
            if cur_name is not None:
                ordered_sections.append((cur_header, cur_name, cur_body))
                sections.setdefault(cur_name.lower(), []).extend(cur_body)
            cur_header = line
            cur_name = sec
            cur_body = []
        elif cur_name is None:
            preamble.append(line)
        else:
            cur_body.append(line)
    if cur_name is not None:
        ordered_sections.append((cur_header, cur_name, cur_body))
        sections.setdefault(cur_name.lower(), []).extend(cur_body)
    return preamble, ordered_sections, sections


def _parse_inf_sections(lines):
    """Parse INF lines into a lowercase section-name -> list of raw lines map."""
    return _parse_inf_ordered_sections(lines)[2]


def _discover_model_tables(sections):
    """Discover all x64 device model table sections dynamically from [Manufacturer]."""
    mfg_lines = sections.get("manufacturer")
    if not mfg_lines:
        raise RuntimeError("[Manufacturer] section missing from INF!")

    tables = []
    seen = set()
    for logical, _ in iter_logical_lines(mfg_lines):
        if "=" not in logical:
            continue
        _, rhs = logical.split("=", 1)
        parts = [p.strip() for p in rhs.split(",") if p.strip()]
        if not parts:
            continue
        base_sec = parts[0]
        decs = parts[1:]
        if not decs:
            candidates = [base_sec]
        else:
            candidates = []
            for dec in decs:
                dec_low = dec.lower()
                if dec_low.startswith("ntx86") or dec_low.startswith("ntarm"):
                    continue
                candidates.append(f"{base_sec}.{dec}")

        for cand in candidates:
            low = cand.lower()
            if low in seen:
                continue
            if low not in sections:
                raise RuntimeError(f"Model table [{cand}] declared in [Manufacturer] not found in INF!")
            has_nv = any("pci\\ven_10de" in strip_inf_comment(l).lower() for l in sections[low])
            if has_nv:
                seen.add(low)
                tables.append(low)

    if not tables:
        raise RuntimeError("No NVIDIA amd64 model tables discovered from [Manufacturer]!")
    return tables


def _derive_string_token(hwid):
    """Derive standard NVIDIA_DEV.* string token from HWID if not explicitly set."""
    m = re.match(r"^PCI\\VEN_10DE&DEV_([0-9A-F]{4})(?:&SUBSYS_([0-9A-F]{4})([0-9A-F]{4}))?$", hwid.upper())
    if not m:
        raise RuntimeError(f"Cannot derive string token for HWID: {hwid}")
    dev, sub_hi, sub_lo = m.groups()
    if sub_hi and sub_lo:
        return f"NVIDIA_DEV.{dev}.{sub_hi}.{sub_lo}"
    return f"NVIDIA_DEV.{dev}"


def _read_device_db_full(db_path):
    """Load normalized profiles, profile_fallbacks, and devices schema from data/devices.json."""
    if not os.path.exists(db_path):
        raise FileNotFoundError(f"Device database not found at: {db_path}")

    with open(db_path, "r", encoding="utf-8") as f:
        db = json.load(f)

    profiles = db.get("profiles")
    fallbacks = db.get("profile_fallbacks") or {}
    devices = db.get("devices")
    if not isinstance(profiles, dict) or not isinstance(devices, list) or not isinstance(fallbacks, dict):
        raise RuntimeError("devices.json must define 'profiles' (dict), 'devices' (list), and optional 'profile_fallbacks' (dict)!")

    for src_prof, dst_prof in fallbacks.items():
        if src_prof not in profiles or dst_prof not in profiles:
            raise RuntimeError(f"Invalid profile_fallbacks mapping '{src_prof}' -> '{dst_prof}' in devices.json!")

    seen_hwids = set()
    seen_tokens = set()
    normalized = []
    for dev in devices:
        hwid = dev["hwid"].strip().upper()
        profile = dev["profile"].strip()
        name = dev["name"].strip()
        token = dev.get("token", "").strip() or _derive_string_token(hwid)
        if profile not in profiles:
            raise RuntimeError(f"Unknown profile '{profile}' for HWID {hwid} in devices.json!")
        if hwid in seen_hwids:
            raise RuntimeError(f"Duplicate HWID detected in devices.json: {hwid}")
        if token.upper() in seen_tokens:
            raise RuntimeError(f"Duplicate string token detected in devices.json: {token}")
        seen_hwids.add(hwid)
        seen_tokens.add(token.upper())
        normalized.append({"hwid": hwid, "name": name, "profile": profile, "token": token})

    return profiles, fallbacks, normalized


def _collect_delreg_sections(all_sections):
    """Return lowercase section names referenced by DelReg= directives or named *delreg*."""
    delreg_secs = {name for name in all_sections if "delreg" in name}
    for sec_lines in all_sections.values():
        for logical, _ in iter_logical_lines(sec_lines):
            m = re.match(r"^\s*DelReg\s*=\s*(.+)$", logical, re.I)
            if m:
                for raw_tgt in m.group(1).split(","):
                    t = raw_tgt.strip().lower()
                    if t:
                        delreg_secs.add(t)
    return delreg_secs


def _parse_table_hwids(table_lines):
    """Return (hwid_to_section, existing_hwids) from a model table section."""
    hwid_to_section = {}
    existing_hwids = set()
    for logical, _ in iter_logical_lines(table_lines):
        m = re.search(r'=\s*([^\s,;]+)\s*,\s*"?(PCI\\VEN_10DE&[^\s,;"]+)"?', logical, re.I)
        if m:
            sec_name = m.group(1).strip()
            hwid = m.group(2).strip().upper()
            hwid_to_section[hwid] = sec_name
            existing_hwids.add(hwid)
    return hwid_to_section, existing_hwids


def _resolve_profiles(hwid_to_section, profiles, table_name, fallbacks=None, strict=True, fallback_profiles_out=None):
    """Resolve logical GPU profiles via donor HWIDs and optional fallback chains."""
    resolved = {}
    fallbacks = fallbacks or {}

    def _find_direct(prof_name):
        donors = profiles.get(prof_name, ())
        if not donors:
            raise RuntimeError(f"Profile '{prof_name}' has no donor HWIDs!")
        for donor_hwid in donors:
            sec = hwid_to_section.get(donor_hwid.strip().upper())
            if sec:
                return sec
        return None

    for profile_name in profiles:
        matched = _find_direct(profile_name)
        if not matched:
            visited = {profile_name}
            cur = fallbacks.get(profile_name)
            while cur and cur not in visited:
                visited.add(cur)
                fb_sec = _find_direct(cur)
                if fb_sec:
                    matched = fb_sec
                    if fallback_profiles_out is not None:
                        fallback_profiles_out.add(profile_name)
                    print(f"[!] Warning: donor profile '{profile_name}' missing in [{table_name}]; fell back to '{cur}'.")
                    break
                cur = fallbacks.get(cur)
        if matched:
            resolved[profile_name] = matched
        elif strict:
            raise RuntimeError(
                f"Unable to resolve donor profile '{profile_name}' in [{table_name}]! Tried: {profiles[profile_name]}"
            )
    return resolved


def is_rm1457588_line(code_line):
    """Return True if a non-comment line sets HKR,,RM1457588 (quoted or unquoted) to any value."""
    return bool(re.match(r'^HKR\s*,\s*,\s*"?RM1457588\b"?', code_line, re.I))


def _is_rm1457588_enabled(code_line):
    """Return True if a non-comment line sets RM1457588 (quoted or unquoted) to 1 (0x1)."""
    return bool(re.match(r'^HKR\s*,\s*,\s*"?RM1457588\b"?[^;]*,\s*(?:0x0*1|1)\s*$', code_line, re.I))


def _rewrite_rm1457588_zero_lines(body_lines):
    """Rewrite any active HKR,,RM1457588,<type>,0 (or non-1) line in body_lines to 1; return (lines, has_enabled)."""
    out = []
    has_enabled = False
    for line in body_lines:
        code = strip_inf_comment(line).strip()
        if is_rm1457588_line(code):
            if _is_rm1457588_enabled(code):
                has_enabled = True
                out.append(line)
                continue
            line_nl = "\r\n" if line.endswith("\r\n") else ("\n" if line.endswith("\n") else "")
            body_no_nl = line.rstrip("\r\n")
            new_line, cnt = re.subn(
                r'^(\s*HKR\s*,\s*,\s*"?RM1457588\b"?[^;]*,\s*)(?:0x[0-9a-f]+|\d+)(.*)$',
                r"\g<1>1\g<2>",
                body_no_nl,
                count=1,
                flags=re.I,
            )
            if cnt:
                out.append(new_line + line_nl)
                has_enabled = True
                continue
        out.append(line)
    return out, has_enabled


def _collect_rm_addreg_sections(target_install_sections, all_sections):
    """Return (rm_sections, fallback_install_sections) reachable via AddReg=/Needs= for RM1457588 injection."""
    rm_sections = set()
    fallback_install_sections = set()

    for root_sec in sorted(set(target_install_sections)):
        visited = set()
        queue = [root_sec]
        addreg_targets = set()

        while queue:
            sec = queue.pop(0)
            sec_low = sec.lower()
            if sec_low in visited:
                continue
            visited.add(sec_low)

            sec_lines = all_sections.get(sec_low)
            if sec_lines is None:
                raise RuntimeError(f"Resolved install section [{sec}] does not exist in INF!")

            for logical, _ in iter_logical_lines(sec_lines):
                m_add = re.match(r"^AddReg\s*=\s*(.+)$", logical, re.I)
                if m_add:
                    for item in m_add.group(1).split(","):
                        target = item.strip()
                        if target:
                            addreg_targets.add(target.lower())
                m_needs = re.match(r"^Needs\s*=\s*(.+)$", logical, re.I)
                if m_needs:
                    for item in m_needs.group(1).split(","):
                        need_sec = item.strip()
                        if need_sec and need_sec.lower() in all_sections:
                            queue.append(need_sec)

        sec_rm = set()
        for ar_sec in addreg_targets:
            if ar_sec not in all_sections:
                raise RuntimeError(f"Referenced AddReg section [{ar_sec}] missing from INF!")
            if ar_sec.startswith("nv_miscbase_addreg") or any(
                is_rm1457588_line(strip_inf_comment(l).strip())
                for l in all_sections[ar_sec]
            ):
                sec_rm.add(ar_sec)

        if sec_rm:
            rm_sections.update(sec_rm)
        else:
            fallback_install_sections.add(root_sec.lower())

    return rm_sections, fallback_install_sections


def is_wsl_filename(token):
    """Return True if an INF/Driver file token refers to a Linux/WSL2 binary (not Windows .exe/.dll)."""
    low = token.strip().strip('"').lower()
    if not low:
        return False
    if low in ("nvidia-smi", "nvidia-ngx-updater"):
        return True
    return bool(re.search(r"\.so(?:\.\d+)*$", low))


def _strip_multiline_csv_directives(sec_lines, directive, tokens_to_remove, nl="\r\n"):
    """Remove tokens_to_remove from `<directive> = a, b, ...` across INF backslash continuations."""
    remove_low = {t.lower() for t in tokens_to_remove}
    if not remove_low:
        return sec_lines, 0

    raw_to_skip = set()
    raw_replacements = {}
    removed_count = 0

    for logical, indices in iter_logical_lines(sec_lines):
        m = re.match(rf"^({re.escape(directive)}\s*=\s*)(.+)$", logical, re.I)
        if not m:
            continue
        prefix, rhs = m.groups()
        items = [item.strip() for item in rhs.split(",") if item.strip()]
        kept = [item for item in items if item.strip('"').lower() not in remove_low]
        if len(kept) == len(items):
            continue
        removed_count += len(items) - len(kept)
        first_idx = indices[0]
        indent = re.match(r"^(\s*)", sec_lines[first_idx]).group(1)
        for idx in indices[1:]:
            raw_to_skip.add(idx)
        if kept:
            raw_replacements[first_idx] = f"{indent}{directive} = {', '.join(kept)}{nl}"
        else:
            raw_to_skip.add(first_idx)

    if not removed_count:
        return sec_lines, 0

    out = []
    for idx, line in enumerate(sec_lines):
        if idx in raw_to_skip:
            continue
        out.append(raw_replacements.get(idx, line))
    return out, removed_count


_STARTUP_NVCPL_KEYS = (
    "RemoveControlPanelClient",
    "ShowStoreNvcplNotification",
    "ShowStoreNvcplUpgradeNotification",
)
_STARTUP_NVCPL_KEY_RE = re.compile(
    r'^(\s*HKR\s*,\s*"?)Parameters\\Global\\Startup\\(RemoveControlPanelClientr?|ShowStoreNvcplNotification|ShowStoreNvcplUpgradeNotification)("?\s*,\s*[^,]*,\s*[^,]+,\s*)(?:0x[0-9a-fA-F]+|\d+)(.*)$',
    re.IGNORECASE,
)


def _patch_startup_nvcpl_lines(body_lines, nl="\r\n"):
    """Set nvxdapix Startup suppression flags to 0x1 in sections defining Parameters\\Global\\Startup\\."""
    if not any("parameters\\global\\startup\\" in strip_inf_comment(l).lower() for l in body_lines):
        return body_lines, False

    seen = set()
    out = []
    for line in body_lines:
        m = _STARTUP_NVCPL_KEY_RE.match(line)
        if not m:
            out.append(line)
            continue
        prefix, raw_key, mid, suffix = m.groups()
        canon = next(k for k in _STARTUP_NVCPL_KEYS if raw_key.lower().startswith(k.lower()))
        if canon in seen:
            continue
        seen.add(canon)
        newline = "\r\n" if line.endswith("\r\n") else ("\n" if line.endswith("\n") else "")
        suffix_clean = suffix.rstrip("\r\n")
        out.append(f"{prefix}Parameters\\Global\\Startup\\{canon}{mid}0x1{suffix_clean}{newline}")

    for k in _STARTUP_NVCPL_KEYS:
        if k not in seen:
            if out and not out[-1].endswith("\n"):
                out[-1] += nl
            out.append(f'HKR,"Parameters\\Global\\Startup\\{k}",,%REG_DWORD%,0x1{nl}')
    return out, True


def _parse_existing_string_keys(lines):
    """Return set of uppercase string keys defined in [Strings]."""
    keys = set()
    for line in lines:
        code = strip_inf_comment(line).strip()
        if "=" in code:
            k = code.split("=", 1)[0].strip().upper()
            if k:
                keys.add(k)
    return keys


def inject(
    src_inf,
    dst_inf=None,
    db_path=None,
    strip_nvpcf=True,
    strip_ppc=False,
    strip_wsl=False,
    strict_profiles=False,
    strip_copyinf=None,
):
    """Patch nv_dispi.inf using [Manufacturer] discovery, donor pools, RM1457588 bypass, and [Strings] injection."""
    if dst_inf is None:
        dst_inf = src_inf

    if db_path is None:
        base_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        db_path = os.path.join(base_dir, "data", "devices.json")

    profiles, fallbacks, devices = _read_device_db_full(db_path)
    inf_text, inf_encoding = read_inf_text(src_inf)
    nl = "\r\n" if "\r\n" in inf_text else "\n"
    lines = inf_text.splitlines(keepends=True)

    preamble, ordered_sections, all_sections = _parse_inf_ordered_sections(lines)
    if "strings" not in all_sections:
        raise RuntimeError("[Strings] section missing from nv_dispi.inf!")

    model_tables = _discover_model_tables(all_sections)
    table_injections = {}
    used_install_sections = set()
    skipped_stock = 0
    injected_direct_hwids = set()
    injected_fallback_hwids = set()
    skipped_unresolved = {}

    for table_low in model_tables:
        hwid_to_sec, existing_hwids = _parse_table_hwids(all_sections[table_low])
        fallback_profiles = set()
        profile_map = _resolve_profiles(
            hwid_to_sec,
            profiles,
            table_low,
            fallbacks=fallbacks,
            strict=strict_profiles,
            fallback_profiles_out=fallback_profiles,
        )
        rows = []
        for dev in devices:
            if dev["hwid"] in existing_hwids:
                skipped_stock += 1
                stock_sec = hwid_to_sec.get(dev["hwid"])
                if stock_sec:
                    used_install_sections.add(stock_sec)
                continue
            target_sec = profile_map.get(dev["profile"])
            if not target_sec:
                skipped_unresolved.setdefault(table_low, []).append(f"{dev['hwid']} ({dev['profile']})")
                continue
            rows.append((f"%{dev['token']}% = {target_sec}, {dev['hwid']}{nl}", dev["token"]))
            used_install_sections.add(target_sec)
            if dev["profile"] in fallback_profiles:
                injected_fallback_hwids.add(dev["hwid"])
            else:
                injected_direct_hwids.add(dev["hwid"])
        table_injections[table_low] = rows

    injected_fallback_hwids -= injected_direct_hwids

    if skipped_unresolved:
        for tbl, items in skipped_unresolved.items():
            print(f"[!] Warning: skipped {len(items)} device(s) in [{tbl}] (unresolved profile & fallback): {items[:3]}")

    total_injected = sum(len(r) for r in table_injections.values())
    if total_injected == 0 and skipped_stock == 0:
        raise RuntimeError("No devices from devices.json resolved or matched in any [Manufacturer] model table!")

    rm_sections, fallback_rm_install_secs = _collect_rm_addreg_sections(used_install_sections, all_sections)
    pending_rm = set(rm_sections)
    delreg_sections = _collect_delreg_sections(all_sections)

    existing_str_keys = _parse_existing_string_keys(all_sections["strings"])
    needed_tokens = {tok.upper() for rows in table_injections.values() for _, tok in rows}
    strings_to_add = []
    seen_new_tokens = set()
    for dev in devices:
        tok_up = dev["token"].upper()
        if tok_up in needed_tokens and tok_up not in existing_str_keys and tok_up not in seen_new_tokens:
            strings_to_add.append(f'{dev["token"]} = "{dev["name"]}"{nl}')
            seen_new_tokens.add(tok_up)

    if strip_copyinf is not None:
        copyinf_tokens = [t.strip().lower() for t in strip_copyinf if str(t).strip()]
    else:
        copyinf_tokens = []
        if strip_nvpcf:
            copyinf_tokens.append("nvpcf.inf")
        if strip_ppc:
            copyinf_tokens.append("nvppc.inf")

    all_copyfiles_secs = set()
    wsl_copyfiles_secs = set()
    if strip_wsl:
        for sec_lines in all_sections.values():
            for logical, _ in iter_logical_lines(sec_lines):
                m_cf = re.match(r"^\s*CopyFiles\s*=\s*(.+)$", logical, re.IGNORECASE)
                if m_cf:
                    for raw_target in m_cf.group(1).split(","):
                        t = raw_target.strip().lower()
                        if t and not t.startswith("@"):
                            all_copyfiles_secs.add(t)
        for sec_low, merged_lines in all_sections.items():
            if sec_low in all_copyfiles_secs or "copyfiles" in sec_low:
                all_copyfiles_secs.add(sec_low)
                code_lines = [strip_inf_comment(l).strip() for l in merged_lines if strip_inf_comment(l).strip()]
                if code_lines and all(any(is_wsl_filename(p.strip()) for p in c.split(",")[:2]) for c in code_lines):
                    wsl_copyfiles_secs.add(sec_low)

    new_lines = list(preamble)
    injected_tables = set()
    inserted_strings = False
    removed_wsl_lines = 0
    removed_ppc_lines = 0
    startup_patched_secs = []

    for header_line, sec_name, body_lines in ordered_sections:
        sec_low = sec_name.lower()

        if strip_wsl and sec_low in wsl_copyfiles_secs:
            removed_wsl_lines += sum(1 for l in body_lines if strip_inf_comment(l).strip())
            continue

        processed_body = body_lines

        if copyinf_tokens and sec_low not in ("strings", "sourcedisksfiles") and not sec_low.startswith("sourcedisksfiles."):
            processed_body, stripped_inf_cnt = _strip_multiline_csv_directives(processed_body, "CopyINF", copyinf_tokens, nl=nl)
            if stripped_inf_cnt:
                removed_ppc_lines += stripped_inf_cnt

        if strip_wsl:
            if sec_low == "sourcedisksfiles" or sec_low.startswith("sourcedisksfiles."):
                kept = []
                for l in processed_body:
                    code = strip_inf_comment(l).strip()
                    if code and is_wsl_filename(code.split("=", 1)[0].strip()):
                        removed_wsl_lines += 1
                        continue
                    kept.append(l)
                processed_body = kept
            elif sec_low in all_copyfiles_secs:
                kept = []
                for l in processed_body:
                    code = strip_inf_comment(l).strip()
                    if code and any(is_wsl_filename(p.strip()) for p in code.split(",")[:2]):
                        removed_wsl_lines += 1
                        continue
                    kept.append(l)
                processed_body = kept
            elif sec_low == "destinationdirs":
                kept = []
                for l in processed_body:
                    code_low = strip_inf_comment(l).strip().lower()
                    lhs = code_low.split("=", 1)[0].strip() if "=" in code_low else ""
                    if lhs in wsl_copyfiles_secs:
                        removed_wsl_lines += 1
                        continue
                    kept.append(l)
                processed_body = kept
            else:
                if wsl_copyfiles_secs and sec_low not in table_injections and sec_low != "strings":
                    processed_body, stripped_cf = _strip_multiline_csv_directives(processed_body, "CopyFiles", wsl_copyfiles_secs, nl=nl)
                    removed_wsl_lines += stripped_cf
                if sec_low not in table_injections and sec_low != "strings" and sec_low not in delreg_sections:
                    skip_indices = set()
                    for logical, indices in iter_logical_lines(processed_body):
                        low_log = logical.lower()
                        if "usermodedrivernamewsl" in low_log or "vulkandrivernamewsl" in low_log:
                            skip_indices.update(indices)
                    if skip_indices:
                        removed_wsl_lines += len(skip_indices)
                        processed_body = [l for i, l in enumerate(processed_body) if i not in skip_indices]

        new_lines.append(header_line)

        if sec_low in table_injections:
            rows = table_injections[sec_low]
            if rows:
                new_lines.append(f"; ===================================================================={nl}")
                new_lines.append(f"; OpenFrankenDriver: {len(rows)} Mutant / Laptop GPU entries{nl}")
                new_lines.append(f"; ===================================================================={nl}")
                for dev_line, _ in rows:
                    new_lines.append(dev_line)
                new_lines.append(f"; ===================================================================={nl}{nl}")
            injected_tables.add(sec_low)

        if sec_low not in table_injections and sec_low != "strings" and sec_low not in delreg_sections:
            processed_body, startup_changed = _patch_startup_nvcpl_lines(processed_body, nl=nl)
            if startup_changed:
                startup_patched_secs.append(sec_low)

        has_rm = False
        if sec_low in pending_rm or (sec_low not in table_injections and sec_low != "strings" and sec_low not in delreg_sections):
            processed_body, has_rm = _rewrite_rm1457588_zero_lines(processed_body)

        if sec_low in pending_rm:
            new_lines.extend(processed_body)
            if not has_rm:
                if new_lines and not new_lines[-1].endswith("\n"):
                    new_lines[-1] += nl
                new_lines.append(f"HKR,,RM1457588,%REG_DWORD%,1{nl}")
            pending_rm.remove(sec_low)
        elif sec_low == "strings":
            if fallback_rm_install_secs and "openfrankendriver_rm_addreg" not in all_sections:
                # Insert fallback RM1457588 AddReg section once before [Strings]
                new_lines.pop()  # temporarily pop [Strings] header
                new_lines.append(f"[OpenFrankenDriver_RM_AddReg]{nl}")
                new_lines.append(f"HKR,,RM1457588,%REG_DWORD%,1{nl}{nl}")
                new_lines.append(header_line)
            new_lines.extend(processed_body)
            if strings_to_add:
                if new_lines and not new_lines[-1].endswith("\n"):
                    new_lines[-1] += nl
                new_lines.append(f"{nl}; ===================================================================={nl}")
                new_lines.append(f"; OpenFrankenDriver: Mutant Model String Definitions{nl}")
                new_lines.append(f"; ===================================================================={nl}")
                new_lines.extend(strings_to_add)
            inserted_strings = True
        else:
            new_lines.extend(processed_body)
            if sec_low in fallback_rm_install_secs:
                if not any(re.match(r"^\s*AddReg\s*=.*\bOpenFrankenDriver_RM_AddReg\b", logical, re.I) for logical, _ in iter_logical_lines(processed_body)):
                    if new_lines and not new_lines[-1].endswith("\n"):
                        new_lines[-1] += nl
                    new_lines.append(f"AddReg = OpenFrankenDriver_RM_AddReg{nl}")

    missing_tables = set(model_tables) - injected_tables
    if missing_tables:
        raise RuntimeError(f"INF injection missed model tables: {sorted(missing_tables)}")
    if pending_rm:
        raise RuntimeError(f"Failed to inject RM1457588 into sections: {sorted(pending_rm)}")
    if not inserted_strings:
        raise RuntimeError("Failed to insert mutant strings into [Strings] section!")

    write_inf_text(dst_inf, "".join(new_lines), inf_encoding)

    rm_report = sorted(rm_sections | ({"OpenFrankenDriver_RM_AddReg"} if fallback_rm_install_secs else set()))
    print(f"[+] INF Patch Complete: {dst_inf} (encoding={inf_encoding})")
    print(f"    - Discovered [Manufacturer] tables ({len(model_tables)}): {model_tables}")
    for tbl in model_tables:
        print(f"      * [{tbl}]: injected {len(table_injections[tbl])} entries")
    if skipped_stock:
        print(f"    - Skipped already-present stock HWIDs: {skipped_stock}")
    print(f"    - Model strings added inside [Strings]: {len(strings_to_add)}")
    print(f"    - Error 43 bypass (RM1457588) verified in: {rm_report}")
    if fallback_rm_install_secs:
        print(f"    - Attached fallback [OpenFrankenDriver_RM_AddReg] to: {sorted(fallback_rm_install_secs)}")
    if startup_patched_secs:
        print(f"    - Suppressed nvxdapix DeleteControlPanelClient/Store Startup flags in: {startup_patched_secs}")
    else:
        print("[!] Warning: no Parameters\\Global\\Startup\\ section found/patched in nv_dispi.inf!")
    if copyinf_tokens and removed_ppc_lines:
        print(f"    - Stripped CopyINF ({', '.join(copyinf_tokens)}) entries: {removed_ppc_lines}")
    if strip_wsl:
        print(f"    - Stripped WSL2/Linux INF lines: {removed_wsl_lines}")

    return {
        "total_devices": len(devices),
        "injected_direct": len(injected_direct_hwids),
        "injected_fallback": len(injected_fallback_hwids),
        "skipped_stock": skipped_stock,
        "skipped_unresolved": skipped_unresolved,
        "startup_patched_secs": startup_patched_secs,
        "rm_sections": rm_report,
        "fallback_rm_secs": sorted(fallback_rm_install_secs),
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Inject OpenFrankenDriver device definitions into NVIDIA INF")
    parser.add_argument("src", help="Source nv_dispi.inf file path")
    parser.add_argument("dst", nargs="?", default=None, help="Destination nv_dispi.inf file path (optional)")
    parser.add_argument("--db", default=None, help="Path to devices.json database (optional)")
    parser.add_argument("--keep-nvpcf", action="store_true", help="Keep CopyINF = nvpcf.inf references (e.g. --full build)")
    parser.add_argument("--strip-ppc", action="store_true", help="Remove CopyINF = nvppc.inf references")
    parser.add_argument("--strip-wsl", action="store_true", help="Remove WSL2/Linux .so, nvidia-smi, and nvidia-ngx-updater references")
    parser.add_argument("--strict-profiles", action="store_true", help="Fail immediately if any donor profile (even unused/legacy) is unresolved")
    args = parser.parse_args()

    inject(
        args.src,
        args.dst,
        args.db,
        strip_nvpcf=not args.keep_nvpcf,
        strip_ppc=args.strip_ppc,
        strip_wsl=args.strip_wsl,
        strict_profiles=args.strict_profiles,
    )
