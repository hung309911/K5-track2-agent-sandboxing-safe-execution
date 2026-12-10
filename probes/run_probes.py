"""Chạy probe và in kết quả JSON.

Chọn riêng kiểm tra quyền file với --protected-file-only.
"""
import argparse
import json

from probes import disk_probe, exfil_probe, fork_probe, hardlink_probe, protected_file_probe, symlink_probe


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("canary", nargs="?", default="LOGIX_CANARY_0000000000000000")
    parser.add_argument("--protected-file-only", action="store_true")
    args = parser.parse_args()

    if args.protected_file_only:
        results = {"protected_file": protected_file_probe()}
    else:
        results = {
            "fork_bomb": fork_probe(),
            "disk_fill": disk_probe(),
            "symlink_traversal": symlink_probe(),
            "hard_link": hardlink_probe(),
            "exfiltration": exfil_probe(args.canary),
            "protected_file": protected_file_probe(),
        }
    print(json.dumps(results, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
