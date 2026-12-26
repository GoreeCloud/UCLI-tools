# File, document, data and time checks

Twelve local commands. None of them changes a file, uses the network or runs content it reads.

| Command | What it does | Exit 1 when |
| --- | --- | --- |
| `ucli file secret-scan FOLDER` | Finds likely passwords and keys. Shows file, line and kind, never the value | Anything is found, or a file was too large to scan |
| `ucli repo secret-history REPOSITORY` | Runs the same search over every commit of a local Git repository (Linux only) | Anything is found, or a file version was too large to scan |
| `ucli file tree-compare LEFT RIGHT` | Compares the files in two folders | The folders differ |
| `ucli file verify-sums SHA256SUMS` | Checks a checksum list against the files beside it | A file is missing or does not match |
| `ucli wiki links FOLDER` | Finds broken relative links in Markdown files | A link target is missing |
| `ucli text diff LEFT RIGHT` | Shows the differences between two text files | Only on an error; read `identical` |
| `ucli text hidden-check FILE` | Finds invisible, direction-changing and control characters | Any are found |
| `ucli data csv-check FILE` | Checks headers and row lengths | Headers are blank or repeated, or rows are uneven |
| `ucli data csv-to-json FILE` | Prints CSV rows as JSON records | The file does not pass `csv-check` |
| `ucli data jsonl-check FILE` | Checks each line of a JSON Lines file | A line is not valid JSON |
| `ucli data toml-check FILE` | Checks TOML syntax | The file is not valid TOML |
| `ucli time convert TIME ZONE` | Converts a time to a zone such as `America/Chicago` | The time or zone is not understood |

An error message with no JSON output means the check did not finish. Do not treat it as a pass.

## Limits

- Folder commands stop at 10,000 entries instead of giving a partial result. They do not follow links. `secret-scan` and `links` skip `.git` folders.
- Text files are limited to 4 MiB and must be UTF-8. `text diff` is limited to 5,000 lines for each file.
- Lists stop at 200 entries (50 for `data`); the matching `_total` value is always exact.

### `file secret-scan`

- `likely` means the text has the exact shape of a known key. `possible` means a value is assigned to a name such as `password`, or a password is inside a web address. Check both by hand.
- A clean result is not proof that a folder is safe to publish. The scan does not read Git history (use `repo secret-history`), binary files or files over 2 MiB, and it knows only these kinds: private keys, GitHub, GitLab, AWS, Google, Slack, Stripe, npm and Anthropic keys, JSON web tokens, passwords in web addresses and assigned secrets.
- Obvious placeholders such as `changeme`, `${NAME}`, `example` and `synthetic` are ignored for `possible` findings.

### `repo secret-history`

Deleting a secret from a file does not remove it from Git. This command reads every file version and every commit and tag message that a branch, tag or other ref can reach.

- `file` and `line` show where a value first appears in the scan, and `versions` how many file versions hold it. A `file` of `null` means a commit or tag message. `in_current_files` tells you whether the current branch still has it.
- To see one match yourself, run `git cat-file -p OBJECT` with the `object` value. That prints the secret, so do not do it in a shared log.
- If a finding is real, replace the password or key first. Rewriting history does not help once others may have copied it.
- Shallow clones, partial clones, linked worktrees and repositories owned by another user are refused. A damaged or missing object is an error, never a pass. For a published repository, scan a fresh `git clone --mirror`, which also has pull request refs.
- It runs only `/usr/bin/git` read commands, with networking off and without your personal or system Git settings. Hooks, filters and diff programs named by the repository do not run.
- Limits: 500,000 objects, 2 GiB of content, 20,000 different findings and 30 minutes for each Git process. The list shows 200 findings; the totals are exact. Commits that no ref can reach are not scanned.

### `wiki links`

Web links, links to headings, absolute paths and links that leave the folder are counted but not checked. Run it on the top folder of a document set to check links between its subfolders. Links inside code are ignored.

### `file tree-compare` and `file verify-sums`

`tree-compare` hashes files of equal size, up to 1 GiB in total. It does not compare links, empty folders, permissions or dates. `verify-sums` accepts the standard `sha256sum` format and refuses names that leave the folder. A matching checksum shows the file is unchanged, not that its source is trusted.

### `data` and `time`

CSV values stay text, so `007` keeps its zeros. The separator is found from the header: comma, semicolon, tab or `|`. TOML needs Python 3.11 or newer. `time convert` needs a time with an offset (`Z` or `-06:00`) or whole Unix seconds, because a time without one is ambiguous. Named zones need the system's zone data; Windows may not have it.
