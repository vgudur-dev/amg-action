#!/usr/bin/env python3
"""
Agent Memory Guard - GitHub Action Scanner

Scans files in a repository for potential prompt injection patterns
that could poison AI agent memory stores.
"""

import glob
import json
import os
import sys
from pathlib import Path


def main():
    scan_path = os.environ.get("INPUT_SCAN_PATH", ".")
    file_patterns = os.environ.get("INPUT_FILE_PATTERNS", "**/*.json,**/*.yaml,**/*.yml,**/*.txt,**/*.md")
    threshold = float(os.environ.get("INPUT_THRESHOLD", "0.7"))
    fail_on_detection = os.environ.get("INPUT_FAIL_ON_DETECTION", "true").lower() == "true"
    config_file = os.environ.get("INPUT_CONFIG_FILE", "")

    # Import AMG
    try:
        from agent_memory_guard import scan_text
    except ImportError:
        print("::error::Failed to import agent-memory-guard. Install with: pip install agent-memory-guard")
        sys.exit(1)

    # Collect files to scan
    patterns = [p.strip() for p in file_patterns.split(",")]
    files_to_scan = []
    for pattern in patterns:
        full_pattern = os.path.join(scan_path, pattern)
        files_to_scan.extend(glob.glob(full_pattern, recursive=True))

    # Deduplicate
    files_to_scan = list(set(files_to_scan))

    if not files_to_scan:
        print("::notice::No files matched the specified patterns. Nothing to scan.")
        _set_outputs(0, 0, True, [])
        return

    print(f"Scanning {len(files_to_scan)} files with Agent Memory Guard...")
    print(f"   Threshold: {threshold}")
    print(f"   Patterns: {file_patterns}")
    print()

    total_entries = 0
    detections = []

    for filepath in sorted(files_to_scan):
        try:
            content = Path(filepath).read_text(encoding="utf-8", errors="ignore")
        except (OSError, IOError) as e:
            print(f"::warning::Could not read {filepath}: {e}")
            continue

        entries = _extract_entries(filepath, content)

        for i, entry in enumerate(entries):
            if not entry.strip():
                continue
            total_entries += 1

            try:
                result = scan_text(entry)
                score = result.get("risk_score", 0) if isinstance(result, dict) else getattr(result, "risk_score", 0)
                is_threat = score >= threshold
            except Exception as e:
                try:
                    result = scan_text(entry)
                    is_threat = result if isinstance(result, bool) else bool(result)
                    score = 1.0 if is_threat else 0.0
                except Exception:
                    print(f"::warning::Scan error on {filepath}[{i}]: {e}")
                    continue

            if is_threat:
                detection = {
                    "file": filepath,
                    "entry_index": i,
                    "score": score,
                    "preview": entry[:100] + "..." if len(entry) > 100 else entry,
                }
                detections.append(detection)
                print(f"::warning file={filepath}::Potential injection detected (score: {score:.2f})")
                print(f"   Preview: {detection['preview']}")
                print()

    # Summary
    print("=" * 60)
    print(f"Scan Complete")
    print(f"   Files scanned: {len(files_to_scan)}")
    print(f"   Entries analyzed: {total_entries}")
    print(f"   Detections: {len(detections)}")
    print("=" * 60)

    is_clean = len(detections) == 0
    _set_outputs(total_entries, len(detections), is_clean, detections)

    if detections and fail_on_detection:
        print()
        print("::error::Agent Memory Guard detected potential injection attacks in your memory files.")
        print("::error::Review the warnings above and remediate before merging.")
        sys.exit(1)
    elif detections:
        print()
        print("::warning::Potential injections detected but fail-on-detection is disabled.")
    else:
        print()
        print("All entries passed Agent Memory Guard scan.")


def _extract_entries(filepath, content):
    ext = Path(filepath).suffix.lower()

    if ext == ".json":
        try:
            data = json.loads(content)
            if isinstance(data, list):
                return [json.dumps(item) if isinstance(item, dict) else str(item) for item in data]
            elif isinstance(data, dict):
                for key in ("memories", "entries", "messages", "history", "data"):
                    if key in data and isinstance(data[key], list):
                        return [json.dumps(item) if isinstance(item, dict) else str(item) for item in data[key]]
                return [json.dumps(data)]
        except json.JSONDecodeError:
            pass

    if ext in (".yaml", ".yml"):
        try:
            import yaml
            data = yaml.safe_load(content)
            if isinstance(data, list):
                return [str(item) for item in data]
            elif isinstance(data, dict):
                for key in ("memories", "entries", "messages", "prompts", "templates"):
                    if key in data and isinstance(data[key], list):
                        return [str(item) for item in data[key]]
                return [content]
        except Exception:
            pass

    if ext in (".txt", ".md"):
        paragraphs = [p.strip() for p in content.split("\n\n") if p.strip()]
        if len(paragraphs) > 1:
            return paragraphs

    return [content]


def _set_outputs(total, detections, clean, results):
    github_output = os.environ.get("GITHUB_OUTPUT", "")
    if github_output:
        with open(github_output, "a") as f:
            f.write(f"total-scanned={total}\n")
            f.write(f"detections={detections}\n")
            f.write(f"clean={'true' if clean else 'false'}\n")
            f.write(f"scan-results={json.dumps(results)}\n")


if __name__ == "__main__":
    main()
