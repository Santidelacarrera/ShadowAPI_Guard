# 1. Record architecture decisions

Date: 2026-12-09 · Status: Accepted

## Context

Contributors need to know why the CLI behaves as it does (for example, why it never sends a request) before they change it. That reasoning was spread over commit messages and review threads.

## Decision

Significant decisions are recorded as numbered Markdown files in `docs/adr/`, one decision per file, using the Nygard format. A pull request that changes one of these decisions adds a new record that supersedes the old one.

## Consequences

- The cost is one short file per significant decision.
- Reviewers can point to a record instead of re-arguing a settled question.
