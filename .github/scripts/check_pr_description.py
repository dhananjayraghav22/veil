#!/usr/bin/env python3
"""Fail the PR check unless the title and description are filled in and concise.

Rules (edit the constants below to change them):
  - title: 10-72 characters, not a placeholder like "Update" or "WIP"
  - description must have these sections, each with real content:
      ## Summary   what changed
      ## Why       the reason for the change
      ## Testing   how it was tested
  - description length (without template comments): 80-2000 characters

Usage: check_pr_description.py EVENT_JSON      (GitHub Actions passes $GITHUB_EVENT_PATH)
       check_pr_description.py --title T --body-file F
"""

import json
import re
import sys

REQUIRED_SECTIONS = ["Summary", "Why", "Testing"]
MIN_SECTION_CHARS = 10
MIN_BODY_CHARS = 80
MAX_BODY_CHARS = 2000
TITLE_MIN, TITLE_MAX = 10, 72
BAD_TITLES = {"update", "updates", "fix", "fixes", "changes", "wip", "test", "patch", "misc"}


def strip_comments(text):
    return re.sub(r"<!--.*?-->", "", text or "", flags=re.S).strip()


def sections(body):
    """Map heading -> content for '## Heading' sections."""
    found = {}
    parts = re.split(r"^##[ \t]+(.+?)[ \t]*$", body, flags=re.M)
    for i in range(1, len(parts), 2):
        found[parts[i].strip().lower()] = parts[i + 1].strip()
    return found


def check(title, body):
    errors = []
    title = (title or "").strip()
    if not TITLE_MIN <= len(title) <= TITLE_MAX:
        errors.append(f"Title must be {TITLE_MIN}-{TITLE_MAX} characters (now {len(title)}).")
    if title.lower().rstrip(".!") in BAD_TITLES or title.lower().startswith("wip"):
        errors.append(f'Title "{title}" doesn\'t say what changed.')

    clean = strip_comments(body)
    if not clean:
        return errors + ["Description is empty. Fill in the PR template: Summary, Why, Testing."]
    if len(clean) < MIN_BODY_CHARS:
        errors.append(f"Description is too short ({len(clean)} characters, minimum {MIN_BODY_CHARS}).")
    if len(clean) > MAX_BODY_CHARS:
        errors.append(f"Description is too long ({len(clean)} characters, maximum {MAX_BODY_CHARS}). "
                      "Keep it concise; put long details in the commits or an issue.")
    found = sections(clean)
    for name in REQUIRED_SECTIONS:
        content = found.get(name.lower())
        if content is None:
            errors.append(f'Missing section "## {name}".')
        elif len(re.sub(r"[\s\-*_>`#]", "", content)) < MIN_SECTION_CHARS:
            errors.append(f'Section "## {name}" is empty or too short.')
    return errors


def main(argv):
    if argv and argv[0] == "--title":
        title = argv[1]
        with open(argv[argv.index("--body-file") + 1]) as f:
            body = f.read()
    else:
        with open(argv[0]) as f:
            pr = json.load(f).get("pull_request") or {}
        title, body = pr.get("title"), pr.get("body")
    errors = check(title, body)
    if errors:
        print("PR description check failed:\n")
        for e in errors:
            print(f"  - {e}")
            print(f"::error title=PR description::{e}")
        print("\nEdit the PR title/description; this check re-runs automatically.")
        return 1
    print("PR title and description look good.")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
