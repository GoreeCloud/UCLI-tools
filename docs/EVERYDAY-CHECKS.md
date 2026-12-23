# File, document, data and time checks

Eleven local commands. None of them changes a file, uses the network or runs content it reads.

| Command | What it does | Exit 1 when |
| --- | --- | --- |
| `ucli file secret-scan FOLDER` | Finds likely passwords and keys. Shows file, line and kind, never the value | Anything is found, or a file was too large to scan |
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
- A clean result is not proof that a folder is safe to publish. The scan does not read Git history, binary files or files over 2 MiB, and it knows only these kinds: private keys, GitHub, GitLab, AWS, Google, Slack, Stripe, npm and Anthropic keys, JSON web tokens, passwords in web addresses and assigned secrets.
- Obvious placeholders such as `changeme`, `${NAME}`, `example` and `synthetic` are ignored for `possible` findings.

### `wiki links`

Web links, links to headings, absolute paths and links that leave the folder are counted but not checked. Run it on the top folder of a document set to check links between its subfolders. Links inside code are ignored.

### `file tree-compare` and `file verify-sums`

`tree-compare` hashes files of equal size, up to 1 GiB in total. It does not compare links, empty folders, permissions or dates. `verify-sums` accepts the standard `sha256sum` format and refuses names that leave the folder. A matching checksum shows the file is unchanged, not that its source is trusted.

### `data` and `time`

CSV values stay text, so `007` keeps its zeros. The separator is found from the header: comma, semicolon, tab or `|`. TOML needs Python 3.11 or newer. `time convert` needs a time with an offset (`Z` or `-06:00`) or whole Unix seconds, because a time without one is ambiguous. Named zones need the system's zone data; Windows may not have it.
