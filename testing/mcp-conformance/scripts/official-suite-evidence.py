"""Read scenario identities and scored checks from the pinned MCP suite."""

import json
from pathlib import Path
import re
import sys


STAMP = re.compile(r"-[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}-[0-9]{2}-[0-9]{2}-[0-9]{3}Z$")
SCENARIO = r"[a-zA-Z0-9_-]+(?:/[a-zA-Z0-9_-]+)*"
STATUSES = ("SUCCESS", "FAILURE", "WARNING", "SKIPPED", "INFO")
CORE = {
    "initialize",
    "tools_call",
    "elicitation-sep1034-client-defaults",
    "sse-retry",
    "auth/metadata-default",
}
BACKCOMPAT = {
    "auth/2025-03-26-oauth-metadata-backcompat",
    "auth/2025-03-26-oauth-endpoint-fallback",
}


def record_identity(identities, name):
    if not re.fullmatch(SCENARIO, name) or name in identities:
        raise ValueError(f"invalid or repeated scenario in roster: {name!r}")
    identities.add(name)


def server_listing(text, revision, selector):
    required, unscored = set(), set()
    server_heading = False
    section = ""
    listing = text.splitlines()
    if selector == "--requirements":
        header = re.match(r"Required for ([^ ]+) \(", text)
        if not header or header[1] != revision:
            raise ValueError(f"missing requirements listing for {revision}")
    for line in listing:
        if line.startswith("Server scenarios"):
            server_heading = True
            section = "required"
        elif line == "Run and reported, but never scored:":
            section = "unscored"
        elif line and not line[0].isspace():
            section = ""
        elif section == "required" and line.startswith("  - "):
            record_identity(required, line[4:].partition(" ")[0])
        elif section == "unscored" and line.startswith("    - "):
            entry = re.fullmatch(rf"    - ({SCENARIO}) \[(server|client|authorization)\]", line)
            if not entry:
                raise ValueError(f"invalid unscored scenario entry: {line!r}")
            if entry[2] == "server":
                record_identity(unscored, entry[1])
    if not server_heading:
        # The pinned legacy selector has no server scenarios for 2024-11-05.
        # A successful listing with only entries also has no role heading.
        lines = [line for line in listing if line.strip()]
        empty_legacy = not lines and revision == "2024-11-05"
        unheaded_roster = lines and all(line.startswith("  - ") for line in lines)
        if selector != "--spec-version" or not (empty_legacy or unheaded_roster):
            raise ValueError("missing server scenario section in listing")
        for line in lines:
            record_identity(required, line[4:].partition(" ")[0])
    if required & unscored:
        raise ValueError("listing marks a required server scenario as unscored")
    return required, unscored


def check_client_roster(log, suite, identities):
    # The pin prints the selected suite's count and creates one dated directory
    # for each started scenario. The global list includes other suites' cases.
    announced = re.findall(
        rf"^Running {suite} suite \(([0-9]+) scenarios\) in parallel\.\.\.$",
        log,
        re.MULTILINE,
    )
    if len(announced) != 1:
        raise ValueError(f"missing or repeated roster announcement for the {suite} suite")
    if not identities or len(identities) != int(announced[0]):
        raise ValueError(
            f"the {suite} suite announced {announced[0]} scenarios and wrote "
            f"{len(identities)} distinct result identities"
        )
    if suite == "backcompat" and identities != BACKCOMPAT:
        raise ValueError("unexpected backcompat roster")
    if suite == "core" and (missing := CORE - identities):
        raise ValueError("core roster is missing scenarios: " + ", ".join(sorted(missing)))


def scenario_paths(role, directory):
    for path in sorted(directory.iterdir()):
        if not path.is_dir():
            continue
        stamp = STAMP.search(path.name)
        if role == "server":
            if stamp and path.name.startswith("server-"):
                yield path.name[len("server-"):stamp.start()], path
        elif stamp:
            yield path.name[:stamp.start()], path
        else:
            for name, result in scenario_paths(role, path):
                yield f"{path.name}/{name}", result


def scenario_results(role, directory):
    newest = {}
    for name, path in scenario_paths(role, directory):
        # Timestamps sort in chronological order for the same identity.
        if name not in newest or path > newest[name]:
            newest[name] = path
    return newest


def coverage(expected, unscored, results):
    if not expected:
        raise ValueError("scenario expectations are empty")
    errors = []
    if missing := expected - results.keys():
        errors.append("missing scenarios: " + ", ".join(sorted(missing)))
    if extras := results.keys() - expected - unscored:
        errors.append("unexpected scenarios: " + ", ".join(sorted(extras)))
    return errors


def summarize(role, results, label, failures):
    errors = []
    counts = dict.fromkeys(STATUSES, 0)
    whole = 0
    for name, result in sorted(results.items()):
        path = result / "checks.json"
        try:
            checks = json.loads(path.read_text(encoding="utf-8"))
            if not isinstance(checks, list) or not checks:
                raise ValueError("no nonempty check list")
            local_counts = dict.fromkeys(STATUSES, 0)
            failure_rows = []
            for check in checks:
                if not isinstance(check, dict) or not isinstance(check.get("id"), str) or not check["id"]:
                    raise ValueError("invalid check identity")
                status = check.get("status")
                if status not in STATUSES:
                    raise ValueError(f"unknown check status {status!r}")
                local_counts[status] += 1
                if status == "FAILURE" and failures:
                    detail = " ".join(str(check.get("description") or check.get("errorMessage") or "").split())[:200]
                    check_id = " ".join(check["id"].split())
                    failure_rows.append(f"{label}\t{name}\t{check_id}\t{detail}\n")
            if failures and failure_rows:
                with open(failures, "a", encoding="utf-8") as failure_file:
                    failure_file.writelines(failure_rows)
            for status in STATUSES:
                counts[status] += local_counts[status]
            statuses = {status for status, count in local_counts.items() if count}
            if role == "server":
                passed = "SUCCESS" in statuses and statuses <= {"SUCCESS", "INFO"}
            else:
                passed = bool(statuses & {"SUCCESS", "WARNING"}) and "FAILURE" not in statuses
            if passed:
                whole += 1
            else:
                errors.append(f"{name}: {path} did not supply passing checks")
        except (OSError, ValueError) as error:
            errors.append(f"{name}: invalid evidence in {path}: {error}")

    row = [len(results), counts["SUCCESS"], counts["FAILURE"], counts["WARNING"]]
    if role == "server":
        row.insert(1, whole)
        row.append(counts["SKIPPED"])
    print(*row, sep="\t")
    return errors


def main():
    operation, *args = sys.argv[1:]
    if operation == "list-server":
        listing, revision, selector, required_path, unscored_path = args
        required, unscored = server_listing(Path(listing).read_text(encoding="utf-8"), revision, selector)
        for path, identities in [(required_path, required), (unscored_path, unscored)]:
            Path(path).write_text("".join(f"{name}\n" for name in sorted(identities)), encoding="utf-8")
        return 0

    if operation == "summarize-client":
        directory, log, label, failures = args
        results = scenario_results("client", Path(directory))
        check_client_roster(Path(log).read_text(encoding="utf-8"), label, results.keys())
        errors = summarize("client", results, label, failures)
    else:
        directory, required_path, unscored_path, label, *failure_paths = args
        expected = set(Path(required_path).read_text(encoding="utf-8").splitlines())
        unscored = set(Path(unscored_path).read_text(encoding="utf-8").splitlines())
        results = scenario_results("server", Path(directory))
        errors = coverage(expected, unscored, results)
        if operation == "cover-server":
            if not errors:
                print(f"  ok: {len(expected)} required scenarios, all executed")
        else:
            failures, = failure_paths
            scored = {name: path for name, path in results.items() if name in expected}
            errors.extend(summarize("server", scored, label, failures))
    for error in errors:
        print(f"{label}: {error}", file=sys.stderr)
    return int(bool(errors))


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (OSError, ValueError) as error:
        sys.exit(f"official suite evidence: {error}")
