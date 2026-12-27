---
name: xquic-pr-formatting
description: Prepare, create, or update the XQUIC pull request title and body for a published branch. Use when producing a draft or refreshing its summary after a push.
---

# XQUIC PR Formatting

1. Load the [delivery rules](../../development/delivery.md) through `pr`.
   Resolve the exact base and head plus the current validation and
   contribution evidence.
2. Use the template specified in the delivery rules. Write the multiline
   body to a Markdown file and submit that file through the GitHub client to
   preserve actual line breaks. Keep agent names and process notes out of
   the published content.
3. Apply the delivery publication rules. For a ready-for-review decision, select `pr-review`.
   Fetch the result from GitHub and check it against the delivery evidence.
4. When the published head changes, repeat the summary against that head
   and its own evidence.

This skill owns the published summary and state checks. Select `git` for
staging, committing, rebasing, or pushing, `ci` for failed checks, and
`pr-comments` for review feedback.
