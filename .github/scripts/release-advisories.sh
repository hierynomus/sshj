#!/usr/bin/env bash
#
# Prints a Markdown section listing the published security advisories that are fixed in a release, for the
# release notes. Prints nothing when the release fixes none.
#
# An advisory counts as fixed in a release when its "patched versions" name that version, so fill that field in
# before publishing an advisory. Published advisories of a public repository can be listed without special
# permissions; GH_TOKEN (the workflow's GITHUB_TOKEN) is only needed for the rate limit.
#
# Usage: release-advisories.sh <version or tag, e.g. v0.42.0> [owner/repo]
set -euo pipefail

version="${1:?usage: $0 <version or tag> [owner/repo]}"
version="${version#v}"
repo="${2:-${GITHUB_REPOSITORY:?no repository given and GITHUB_REPOSITORY is not set}}"

# patched_versions is free text such as "0.42.0", ">= 0.42.0" or "0.41.3, 0.42.0".
gh api --paginate "repos/${repo}/security-advisories?state=published&per_page=100" | jq -r --arg v "$version" '
  [ .[]
    | select([ .vulnerabilities[]?.patched_versions // empty
               | split(",")[]
               | sub("^\\s*(>=|=)?\\s*"; "")
               | sub("\\s+$"; "") ]
             | index($v))
  ]
  | sort_by(.ghsa_id)
  | if length == 0 then empty else
      "## 🔒 Security advisories\n\nThis release fixes:\n\n"
      + ( map("* [\(.ghsa_id)](\(.html_url))"
              + (if .cve_id then " (\(.cve_id))" else "" end)
              + ": \(.summary)"
              + (if .severity then " — \(.severity)" else "" end))
          | join("\n") )
      + "\n"
    end'
