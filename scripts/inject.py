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
    """Write an INF file back preserving its original encoding."""
    with open(path, "w", encoding=encoding) as f:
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


def _parse_inf_sections(lines):
    """Parse INF lines into a lowercase section-name -> list of raw lines map."""
    sections = {}
    current = None
    for line in lines:
        sec = _parse_section_header(line)
        if sec is not None:
            current = sec.lower()
            sections.setdefault(current, [])
        elif current is not None:
            sections[current].append(line)
    return sections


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
            has_nv = any("pci\\ven_10de" in l.lower() for l in sections[low] if not strip_inf_comment(l).strip().startswith(";"))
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


def _load_device_db(db_path):
    """Load normalized profiles + devices schema from data/devices.json."""
    if not os.path.exists(db_path):
        raise FileNotFoundError(f"Device database not found at: {db_path}")

    with open(db_path, "r", encoding="utf-8") as f:
        db = json.load(f)

    profiles = db.get("profiles")
    devices = db.get("devices")
    if not isinstance(profiles, dict) or not isinstance(devices, list):
        raise RuntimeError("devices.json must define 'profiles' (dict) and 'devices' (list)!")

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

    return profiles, normalized


def _parse_table_hwids(table_lines):
    """Return (hwid_to_section, existing_hwids) from a model table section."""
    hwid_to_section = {}
    existing_hwids = set()
    for logical, _ in iter_logical_lines(table_lines):
        m = re.search(r"=\s*([^\s,;]+)\s*,\s*(PCI\\VEN_10DE&[^\s,;]+)", logical, re.I)
        if m:
            sec_name = m.group(1).strip()
            hwid = m.group(2).strip().upper()
            hwid_to_section[hwid] = sec_name
            existing_hwids.add(hwid)
    return hwid_to_section, existing_hwids


def _resolve_profiles(hwid_to_section, profiles, table_name):
    """Resolve logical GPU profiles strictly via donor HWIDs (no hardcoded SectionXXX fallback)."""
    resolved = {}
    for profile_name, donors in profiles.items():
        if not donors:
            raise RuntimeError(f"Profile '{profile_name}' has no donor HWIDs!")
        matched = None
        for donor_hwid in donors:
            sec = hwid_to_section.get(donor_hwid.strip().upper())
            if sec:
                matched = sec
                break
        if not matched:
            raise RuntimeError(
                f"Unable to resolve donor profile '{profile_name}' in [{table_name}]! Tried: {donors}"
            )
        resolved[profile_name] = matched
    return resolved


def _is_rm1457588_enabled(code_line):
    """Return True if a non-comment line sets RM1457588 to 1 (0x1)."""
    return bool(re.match(r"^HKR\s*,\s*,\s*RM1457588\b[^;]*,\s*(?:0x0*1|1)\s*$", code_line, re.I))


def _collect_rm_addreg_sections(target_install_sections, all_sections):
    """Collect nv_miscBase_addreg* sections referenced via AddReg= (following Needs= if present)."""
    visited = set()
    queue = list(target_install_sections)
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

    rm_sections = set()
    for ar_sec in addreg_targets:
        if ar_sec not in all_sections:
            raise RuntimeError(f"Referenced AddReg section [{ar_sec}] missing from INF!")
        if ar_sec.startswith("nv_miscbase_addreg") or any(
            _is_rm1457588_enabled(strip_inf_comment(l).strip())
            for l in all_sections[ar_sec]
        ):
            rm_sections.add(ar_sec)

    if not rm_sections:
        raise RuntimeError("No nv_miscBase_addreg* sections found for target install sections!")
    return rm_sections


def is_wsl_filename(token):
    """Return True if an INF/Driver file token refers to a Linux/WSL2 binary (not Windows .exe/.dll)."""
    low = token.strip().strip('"').lower()
    if not low:
        return False
    if low in ("nvidia-smi", "nvidia-ngx-updater"):
        return True
    return bool(re.search(r"\.so(?:\.\d+)*$", low))


def _strip_multiline_csv_directives(sec_lines, directive, tokens_to_remove):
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
            raw_replacements[first_idx] = f"{indent}{directive} = {', '.join(kept)}\n"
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


def inject(src_inf, dst_inf=None, db_path=None, strip_nvpcf=True, strip_ppc=False, strip_wsl=False):
    """Patch nv_dispi.inf using [Manufacturer] discovery, donor pools, RM1457588 bypass, and [Strings] injection."""
    if dst_inf is None:
        dst_inf = src_inf

    if db_path is None:
        base_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        db_path = os.path.join(base_dir, "data", "devices.json")

    profiles, devices = _load_device_db(db_path)
    inf_text, inf_encoding = read_inf_text(src_inf)
    lines = inf_text.splitlines(keepends=True)

    all_sections = _parse_inf_sections(lines)
    if "strings" not in all_sections:
        raise RuntimeError("[Strings] section missing from nv_dispi.inf!")

    model_tables = _discover_model_tables(all_sections)
    table_injections = {}
    used_install_sections = set()
    skipped_stock = 0

    for table_low in model_tables:
        hwid_to_sec, existing_hwids = _parse_table_hwids(all_sections[table_low])
        profile_map = _resolve_profiles(hwid_to_sec, profiles, table_low)
        rows = []
        for dev in devices:
            if dev["hwid"] in existing_hwids:
                skipped_stock += 1
                continue
            target_sec = profile_map[dev["profile"]]
            rows.append((f"%{dev['token']}% = {target_sec}, {dev['hwid']}\n", dev["token"]))
            used_install_sections.add(target_sec)
        table_injections[table_low] = rows

    rm_sections = _collect_rm_addreg_sections(used_install_sections, all_sections)
    pending_rm = set(rm_sections)

    existing_str_keys = _parse_existing_string_keys(all_sections["strings"])
    needed_tokens = {tok.upper() for rows in table_injections.values() for _, tok in rows}
    strings_to_add = []
    seen_new_tokens = set()
    for dev in devices:
        tok_up = dev["token"].upper()
        if tok_up in needed_tokens and tok_up not in existing_str_keys and tok_up not in seen_new_tokens:
            strings_to_add.append(f'{dev["token"]} = "{dev["name"]}"\n')
            seen_new_tokens.add(tok_up)

    # Split INF into preamble + ordered (header_line, section_name, body_lines) so multi-line directives are handled per-section
    preamble = []
    ordered_sections = []
    cur_header = None
    cur_name = None
    cur_body = []
    for line in lines:
        sec_header = _parse_section_header(line)
        if sec_header is not None:
            if cur_name is not None:
                ordered_sections.append((cur_header, cur_name, cur_body))
            cur_header = line
            cur_name = sec_header
            cur_body = []
        elif cur_name is None:
            preamble.append(line)
        else:
            cur_body.append(line)
    if cur_name is not None:
        ordered_sections.append((cur_header, cur_name, cur_body))

    copyinf_tokens = []
    if strip_nvpcf:
        copyinf_tokens.append("nvpcf.inf")
    if strip_ppc:
        copyinf_tokens.append("nvppc.inf")

    new_lines = list(preamble)
    injected_tables = set()
    inserted_strings = False
    removed_wsl_lines = 0
    removed_ppc_lines = 0

    for header_line, sec_name, body_lines in ordered_sections:
        sec_low = sec_name.lower()

        if strip_wsl and sec_low == "nv_libcuda_copyfiles":
            removed_wsl_lines += sum(1 for l in body_lines if strip_inf_comment(l).strip())
            continue

        processed_body = body_lines

        if copyinf_tokens and sec_low not in ("strings", "sourcedisksfiles") and not sec_low.startswith("sourcedisksfiles."):
            processed_body, stripped_inf_cnt = _strip_multiline_csv_directives(processed_body, "CopyINF", copyinf_tokens)
            if strip_ppc and stripped_inf_cnt:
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
            elif "copyfiles" in sec_low:
                kept = []
                for l in processed_body:
                    code = strip_inf_comment(l).strip()
                    if code and any(is_wsl_filename(p.strip()) for p in code.split(",")[:2]):
                        removed_wsl_lines += 1
                        continue
                    kept.append(l)
                processed_body = kept
            elif "addreg" in sec_low:
                kept = []
                for l in processed_body:
                    code_low = strip_inf_comment(l).strip().lower()
                    if code_low and "usermodedrivernamewsl" in code_low:
                        removed_wsl_lines += 1
                        continue
                    kept.append(l)
                processed_body = kept
            elif sec_low == "destinationdirs":
                kept = []
                for l in processed_body:
                    code_low = strip_inf_comment(l).strip().lower()
                    if code_low.startswith("nv_libcuda_copyfiles"):
                        removed_wsl_lines += 1
                        continue
                    kept.append(l)
                processed_body = kept
            else:
                processed_body, stripped_cf = _strip_multiline_csv_directives(processed_body, "CopyFiles", ["nv_libcuda_copyfiles"])
                removed_wsl_lines += stripped_cf

        new_lines.append(header_line)

        if sec_low in table_injections:
            rows = table_injections[sec_low]
            if rows:
                new_lines.append("; ====================================================================\n")
                new_lines.append(f"; OpenFrankenDriver: {len(rows)} Mutant / Laptop GPU entries\n")
                new_lines.append("; ====================================================================\n")
                for dev_line, _ in rows:
                    new_lines.append(dev_line)
                new_lines.append("; ====================================================================\n\n")
            injected_tables.add(sec_low)

        if sec_low in pending_rm:
            has_rm = any(_is_rm1457588_enabled(strip_inf_comment(l).strip()) for l in processed_body)
            new_lines.extend(processed_body)
            if not has_rm:
                if new_lines and not new_lines[-1].endswith("\n"):
                    new_lines[-1] += "\n"
                new_lines.append("HKR,,RM1457588,%REG_DWORD%,1\n")
            pending_rm.remove(sec_low)
        elif sec_low == "strings":
            new_lines.extend(processed_body)
            if strings_to_add:
                if new_lines and not new_lines[-1].endswith("\n"):
                    new_lines[-1] += "\n"
                new_lines.append("\n; ====================================================================\n")
                new_lines.append("; OpenFrankenDriver: Mutant Model String Definitions\n")
                new_lines.append("; ====================================================================\n")
                new_lines.extend(strings_to_add)
            inserted_strings = True
        else:
            new_lines.extend(processed_body)

    missing_tables = set(model_tables) - injected_tables
    if missing_tables:
        raise RuntimeError(f"INF injection missed model tables: {sorted(missing_tables)}")
    if pending_rm:
        raise RuntimeError(f"Failed to inject RM1457588 into sections: {sorted(pending_rm)}")
    if not inserted_strings:
        raise RuntimeError("Failed to insert mutant strings into [Strings] section!")

    write_inf_text(dst_inf, "".join(new_lines), inf_encoding)

    print(f"[+] INF Patch Complete: {dst_inf} (encoding={inf_encoding})")
    print(f"    - Discovered [Manufacturer] tables ({len(model_tables)}): {model_tables}")
    for tbl in model_tables:
        print(f"      * [{tbl}]: injected {len(table_injections[tbl])} entries")
    if skipped_stock:
        print(f"    - Skipped already-present stock HWIDs: {skipped_stock}")
    print(f"    - Model strings added inside [Strings]: {len(strings_to_add)}")
    print(f"    - Error 43 bypass (RM1457588) verified in: {sorted(rm_sections)}")
    if strip_ppc:
        print(f"    - Stripped nvppc.inf CopyINF entries: {removed_ppc_lines}")
    if strip_wsl:
        print(f"    - Stripped WSL2/Linux INF lines: {removed_wsl_lines}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Inject OpenFrankenDriver device definitions into NVIDIA INF")
    parser.add_argument("src", help="Source nv_dispi.inf file path")
    parser.add_argument("dst", nargs="?", default=None, help="Destination nv_dispi.inf file path (optional)")
    parser.add_argument("--db", default=None, help="Path to devices.json database (optional)")
    parser.add_argument("--keep-nvpcf", action="store_true", help="Keep CopyINF = nvpcf.inf references (e.g. --full build)")
    parser.add_argument("--strip-ppc", action="store_true", help="Remove CopyINF = nvppc.inf references")
    parser.add_argument("--strip-wsl", action="store_true", help="Remove WSL2/Linux .so, nvidia-smi, and nvidia-ngx-updater references")
    args = parser.parse_args()

    inject(
        args.src,
        args.dst,
        args.db,
        strip_nvpcf=not args.keep_nvpcf,
        strip_ppc=args.strip_ppc,
        strip_wsl=args.strip_wsl,
    )
