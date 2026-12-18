<p align="center">
  <img src="assets/swipr-icon.svg" width="56" height="56" alt="">
</p>

<h1 align="center">Swipr</h1>

<p align="center">
  Audit local storage and review cleanup before anything is removed.
</p>

<p align="center">
  <a href="https://skills.sh/kiron0/swipr/swipr">View on skills.sh</a>
  &nbsp;·&nbsp;
  <a href="COMMANDS.md">Command reference</a>
</p>

## What Swipr does

Swipr is a skill for AI agents with local filesystem access. It finds large files, shows which directories use the most space, and flags developer artifacts and possible duplicates for review. It uses file metadata by default. Confirming exact duplicates reads file contents and requires separate approval.

An audit does not delete anything. Swipr can propose specific files for cleanup, but it won’t remove them unless you review and approve the exact plan. Source code, dependencies, credentials, backups, system state, and unknown files are protected from automatic cleanup.

## Try it on sample files

From a clone of this repository, run:

```sh
python scripts/swipr.py demo
```

Swipr runs its real audit on four temporary sample files. The report ranks three
sample folders by size. It never scans your own folders or prepares a removal plan.

```text
Sample folder   Files  Logical size
Downloads          2       384 KiB
Build output       1        96 KiB
Notes              1        16 KiB
```

## Install

For agents that use the Skills CLI:

```sh
npx skills add kiron0/swipr --skill swipr
```

Update with `npx skills update swipr`. The installer requires Node.js 22.20 or later. Swipr’s helpers require Python 3.10 or later.

For Claude Code:

```text
/plugin marketplace add kiron0/swipr
/plugin install swipr@swipr
```

Update with `/plugin marketplace update swipr`. Claude Code 2.1.275 or later also supports `/plugin install swipr --marketplace kiron0/swipr` in one step. If another plugin uses the same name, invoke Swipr with `/swipr:swipr start`.

## Audit your own files

| Where | Start an audit |
| :--- | :--- |
| Codex | `$swipr start` |
| Claude Code | `/swipr start` |
| Other agents | `Use Swipr: start` |

By default, `start` scans the current user profile and shows one review prompt. To get guidance without scanning, use `start --guide`. To start with a single folder, try the first example below.

| Example for Codex | What it shows |
| :--- | :--- |
| `$swipr scan quick --root ~/Downloads` | A bounded audit of one folder |
| `$swipr find large --root ~/Downloads --min-bytes 104857600` | Files of at least 100 MiB in Downloads |
| `$swipr scan developer --root ~/Projects/my-app` | Storage used by a development project |
| `$swipr scan health --root ~/Projects/my-app` | Available disk space and storage pressure |
| `$swipr start --goal duplicates` | Possible duplicates to review before approving any hashing |

A full scan is limited to 100,000 entries, 32 levels, and 60 seconds. Swipr reports partial coverage when it reaches a limit. Additional drives, other user profiles, and protected areas are outside the default scope.

## Review before deleting

Review the proposed files, side effects, and recovery options. Most application and system cleanup uses native controls rather than direct removal. On supported filesystems, choosing **Permanently delete selected files** approves, runs, and verifies removal of the exact selected files. This bypasses Trash and Recycle Bin and cannot be undone. Swipr does not remove whole folders recursively.

| Capability | macOS / Linux | Windows |
| :--- | :--- | :--- |
| Audits and reports | Supported | Supported |
| Exact duplicate hashing | POSIX file handles required | Unavailable |
| Exact permanent removal | POSIX file handles and explicit approval | Local NTFS and explicit approval |
| Native cleanup guidance | Varies by OS | Varies by OS |

## Terminal and developer reference

From a cloned repository:

```sh
python scripts/swipr.py doctor
python scripts/swipr.py scan quick --root "/path/to/folder" --output audit.json
```

Add `--summary-json` to a targeted scan or find command for counts and coverage
without filenames or paths on stdout. Keep saved JSON inventories private: they
can include local file paths. The Skills CLI usually installs the adapter at `.agents/skills/swipr/scripts/swipr.py` in the project.

- [Commands](COMMANDS.md): options, input, output, and approval flows
- [Agent instructions](SKILL.md): how agents should run Swipr and handle results
- [Advanced usage](docs/advanced.md): policies, profiles, reports, and history
- [Platform notes](docs/implementation-status.md): supported operations and limits

[MIT License](LICENSE) · Copyright (c) 2026 Toufiq Hasan Kiron.
