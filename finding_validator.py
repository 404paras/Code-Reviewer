"""Validate change locations and exact quotes from evidence the model received."""


def changed_line(diff, file, line, version):
    for change in diff["changes"]:
        path = change["new_path"] if version == "head" else change["old_path"]
        if path != file:
            continue
        ranges = change["new_ranges"] if version == "head" else change["old_ranges"]
        # Match the specific deletion hunk rather than accepting every old changed line.
        if version == "base" and change["new_path"] is not None:
            ranges = [old for old, new in zip(change["old_ranges"], change["new_ranges"]) if new["count"] == 0]
        if change["status"].startswith("R") and not ranges:
            return True
        if any(r["start"] <= line < r["start"] + r["count"] for r in ranges):
            return True
    return False


def validate_findings(response, diff, package, snapshots):
    if not isinstance(response, dict) or not isinstance(response.get("findings"), list):
        raise ValueError("Review response must be an object containing a findings array")
    if not isinstance(response.get("summary", ""), str):
        raise ValueError("Review summary must be a string")
    snippets = {s["id"]: s for s in package["snippets"]}
    accepted, rejected, seen = [], [], set()
    for number, finding in enumerate(response["findings"]):
        errors = []
        if not isinstance(finding, dict):
            rejected.append({"index": number, "reasons": ["finding must be an object"]})
            continue
        for field in ("file", "title", "explanation", "trigger"):
            if not isinstance(finding.get(field), str) or not finding[field].strip():
                errors.append(f"{field} must be a nonempty string")
        version = finding.get("version", "head")
        line = finding.get("line")
        if not isinstance(version, str) or version not in snapshots:
            errors.append("version must be base or head")
        elif type(line) is not int or line < 1:
            errors.append("line must be a positive integer")
        else:
            text = snapshots[version].text(finding.get("file", "")) if isinstance(finding.get("file"), str) else None
            if text is None or line > len(text.splitlines()):
                errors.append("location does not exist in the cited commit")
            elif not changed_line(diff, finding["file"], line, version):
                errors.append("location is not a changed line")
        if not isinstance(finding.get("severity"), str) or finding["severity"] not in {"critical", "high", "medium", "low"}:
            errors.append("invalid severity")
        evidence = finding.get("evidence")
        if not isinstance(evidence, list) or not evidence:
            errors.append("at least one evidence quote is required")
        else:
            for item in evidence:
                if not isinstance(item, dict):
                    errors.append("evidence must be an object")
                    continue
                snippet_id = item.get("snippet_id")
                snippet = snippets.get(snippet_id) if isinstance(snippet_id, str) else None
                quote = item.get("quote")
                if not snippet:
                    errors.append("evidence references an unknown snippet")
                elif not isinstance(quote, str) or not quote.strip() or quote not in snippet["source"]:
                    errors.append("evidence quote does not appear in the retrieved source")
        if errors:
            rejected.append({"index": number, "reasons": sorted(set(errors))})
            continue
        key = (version, finding["file"], line, finding["title"].strip().casefold())
        if key in seen:
            rejected.append({"index": number, "reasons": ["duplicate finding"]})
            continue
        seen.add(key)
        accepted.append({**finding, "version": version, "snapshot_id": snapshots[version].id, "commit": snapshots[version].commit})
    return {"summary": response.get("summary", ""), "findings": accepted,
            "rejected_findings": rejected,
            "validation": "Locations and exact evidence quotes checked; semantic correctness is not proven."}
