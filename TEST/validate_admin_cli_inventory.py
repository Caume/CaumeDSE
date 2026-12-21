#!/usr/bin/env python3
"""Check the web admin inventory against the installed CLI dispatch tables."""
from collections import Counter
from pathlib import Path
import re
import sys


ROOT = Path(__file__).resolve().parents[1]
INVENTORY = ROOT / "samples/web-admin/CLI_INVENTORY.md"


def literals(text, operand):
    return set(re.findall(rf'strcmp\({re.escape(operand)},\s*"([\w-]+)"\)', text))


def source_rows():
    admin = (ROOT / "admin.c").read_text().split("int main(", 1)[1]
    storage = (ROOT / "storage_migration.c").read_text().split("int cmeStorageMain(", 1)[1]
    owner = (ROOT / "context_owner.c").read_text()
    copy_plan = owner.split("static int cmeCopyOwnerMain(", 1)[1]
    shuffle = owner.split("int cmeContextOwnerMain(", 1)[1]
    column = owner.split("static int cmeColumnOwnerMain(", 1)[1]

    # These ranges contain the selector comparisons, before the option parser.
    selectors = {
        "reprotect-columnfile": literals(admin.split("if (mode) goto arguments;", 1)[0], "argv[i]"),
        "reprotect-storage": literals(storage.split("if (mode) goto done;", 1)[0], "argv[i]"),
        "context-copy-plan": literals(copy_plan.split("{ if (action) goto done; action=argv[i];", 1)[0],
                                      "argv[i]"),
    }
    shuffle_flags = literals(shuffle.split("if (action) goto done;", 1)[0], "argv[i]")
    # Shared parser, but the witness branch has an explicit allowlist and
    # --check is reserved for registered shuffles.
    witness_start = shuffle.index("strcmp(action,", shuffle.index("(witnessCommand && strcmp(action,"))
    witness_end = shuffle.index("(!witnessCommand", witness_start)
    witness_flags = literals(shuffle[witness_start:witness_end], "action")
    non_witness = shuffle_flags - {"--advance", "--reconcile"}
    selectors.update({
        "context-shuffle": non_witness - {"--check"},
        "context-registered-shuffle": non_witness,
        "context-witness": witness_flags,
    })

    # The column command selects its positional action before parsing options.
    column_flags = literals(column.split("preparing=action==", 1)[0], "argv[2]") - {"--help"}
    for suffix in ("admission", "release", "revoke"):
        selectors[f"context-column-{suffix}"] = column_flags - {"publish", "recover"}
    selectors["context-column-publication"] = column_flags - {"complete"}

    commands = literals(admin, "argv[1]") - {"--help"}
    if not selectors.keys() <= commands or any(not actions for actions in selectors.values()):
        raise ValueError("command or selector parser changed; review the inventory validator")
    return {(name, action) for name in commands for action in selectors.get(name, {"—"})}


def documented_rows():
    rows = []
    for line in INVENTORY.read_text(encoding="utf-8").splitlines():
        if not line.startswith("| `"):
            continue
        _, command, action, *_ = line.split("|")
        name = command.strip().strip("`")
        actions = re.findall(r"`([\w-]+)`", action)
        if not actions and action.strip() != "—":
            raise ValueError(f"invalid inventory action cell for {name}: {action.strip()}")
        rows.extend((name, selector) for selector in actions or ["—"])
    return Counter(rows)


def main():
    try:
        expected = source_rows()
        documented = documented_rows()
    except (IndexError, OSError, ValueError) as exc:
        print(f"FAIL admin CLI inventory: {exc}", file=sys.stderr)
        return 1

    issues = {
        "missing": expected - documented.keys(),
        "obsolete": documented.keys() - expected,
        "repeated": {row for row, count in documented.items() if count > 1},
    }
    for label, rows in issues.items():
        for command, action in sorted(rows):
            print(f"FAIL admin CLI inventory: {label} {command} {action}", file=sys.stderr)
    if any(issues.values()):
        return 1
    print(f"Admin CLI inventory validated: {len({command for command, _ in expected})} commands, "
          f"{len(expected)} command/action entries")
    return 0


if __name__ == "__main__":
    sys.exit(main())
