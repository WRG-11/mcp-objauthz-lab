"""Say which rules semgrep dropped because they ran over the time limit.

Semgrep then exits 0 and does not print it, so a file it did not finish looks like a
file without findings. The errors stand only in its JSON output, which this reads.

Answers: did a rule run over the limit, on which file. Does not answer: whether the
dropped rule would have found something, or whether a file was parsed completely.

Usage: report_incomplete_scan.py <semgrep JSON>. Reads FAIL_ON_TIMEOUT, SCAN_TIMEOUT
and GITHUB_STEP_SUMMARY from the environment.
"""

import json
import os
import re
import sys

LISTED = 50
# Semgrep's own default for --timeout-threshold, which the action does not change.
SKIPPED_AFTER = 3


def plain(text):
    """A name from the scanned repository, unable to end a line or a code span."""
    return re.sub(r"[\x00-\x1f\x7f-\x9f\u2028\u2029`]", "?", text)


def timeouts(path):
    """{file: set of rules}. Raises when the output is not what semgrep writes."""
    with open(path, encoding="utf-8") as handle:
        errors = json.load(handle)["errors"]
    found = {}
    for error in errors:
        if error["type"] == "Timeout":
            rule = plain(error["rule_id"].rsplit(".", 1)[-1])
            found.setdefault(plain(error["path"]), set()).add(rule)
    return found


def tell(title, message, summary, fail):
    level = "error" if fail else "warning"
    print(f"::{level} title={title}::" + message.replace("%", "%25"))
    target = os.environ.get("GITHUB_STEP_SUMMARY")
    if target:
        with open(target, "a", encoding="utf-8", newline="\n") as handle:
            handle.write(f"### {title}\n\n{summary}\n")
    return 1 if fail else 0


def main():
    wanted = os.environ["FAIL_ON_TIMEOUT"]
    if wanted not in ("true", "false"):
        print("::error::fail-on-timeout must be true or false")
        return 1
    fail = wanted == "true"
    try:
        found = timeouts(sys.argv[1])
    except (OSError, ValueError, KeyError, TypeError, AttributeError):
        text = "The scan's JSON output could not be read. Whether a rule ran over the time limit is not known."
        return tell("Scan not measured", text, text, fail)
    if not found:
        print("No rule ran over the time limit.")
        return 0

    rules = ", ".join(sorted(set().union(*found.values())))
    text = (
        f"The result is incomplete: rules ran over the limit of {plain(os.environ['SCAN_TIMEOUT'])} seconds"
        f" on {len(found)} file(s) and reported nothing there. Rules: {rules}."
        " Raise the `timeout` input, or read those files by hand."
    )
    lines = [f"- `{file}`: {', '.join(sorted(names))}" for file, names in sorted(found.items())]
    if len(lines) > LISTED:
        lines[LISTED:] = [f"- and {len(lines) - LISTED} more"]
    lines += [
        f"\nSemgrep did not run its other rules on `{file}`: it stops after {SKIPPED_AFTER} timeouts in one file."
        for file, names in sorted(found.items())
        if len(names) >= SKIPPED_AFTER
    ][:LISTED]
    return tell("Incomplete scan", text, text + "\n\n" + "\n".join(lines) + "\n", fail)


if __name__ == "__main__":
    sys.exit(main())
