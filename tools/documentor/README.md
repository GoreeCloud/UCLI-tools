# UCLI Documentor — Document Management

**Product ownership:** This is a module of Ultimate Command Line Tools (UCLI), not a standalone product. Existing executable names remain compatibility interfaces.

A native, local-first document creator and writer for human command-line users and AI agents. Both the Linux CLI and the local Model Context Protocol (MCP) server use one document engine. No cloud account, browser, AI model API or network listener is required for the local engine. The optional experimental loopback HTTP preview is disabled unless explicitly launched.

**Status:** 0.26.0 development preview (unreleased source; 0.25.1 is the latest published prerelease). Linux/Python 3.11+; not a Stable release. The core is original MIT-licensed Python using the standard library. PDF export optionally uses third-party ReportLab (BSD-style license); it is not bundled. Other platforms and hosted MCP clients are not yet qualified.

The 0.25.1 release-blocker fix validates both scoped OpenCloud helper JSON-RPC envelopes and the nested text payload, rejects malformed, ambiguous or duplicate-key replies, and returns a sanitized uncertain-result error. No automatic mutation retry or new authority is introduced. The owner-local CLI and scoped stdio MCP remain the Stable target; hosted HTTP and provider-specific integrations remain outside Stable scope.

The 0.25.2 maintenance change lets existing Markdown/text documents be read and edited up to 1 MiB, the same bound the paged OpenCloud helper already enforces, and preserves complete CRLF pairs byte for byte. New documents, individual edit fragments and every conversion keep the 512 KiB LF-only bound.

Version 0.26.0 adds controlled edits for Markdown documents with a control table: `check-metadata`, `metadata-create`, `metadata-init`, `metadata-patch` and `metadata-restore`. Each change is previewed first, needs the digest from that preview to apply, raises the internal revision by one, sets the last edited time and keeps the earlier version in private history. See [Metadata validation](docs/METADATA-VALIDATION.md).

## Capabilities

| Format | Create | Read | Edit | Export |
| --- | --- | --- | --- | --- |
| Markdown / text | Yes | Yes | Yes | Yes |
| DOCX / ODT | Basic or managed rich Office | Exact embedded source for verified managed files; otherwise text extraction | Exact native or managed packages only | Basic, rich derivative or managed |
| HTML | — | — | — | Structured offline Markdown subset |
| RTF | — | — | — | Static formatted text and tables |
| EPUB | — | — | — | Reflowable EPUB 3 with navigation |
| XLSX | — | — | — | Native multi-sheet workbook from JSON source |
| PPTX | — | — | — | Optional python-pptx; editable title/body text from JSON source |
| PDF | — | — | — | Optional ReportLab; Windows-1252 plus bounded Latin/Greek/Cyrillic with trusted DejaVu fonts |

Native Office files are real ZIP/XML documents, not renamed text. Markdown is the recommended canonical format. The default Office and PDF renderers interpret only heading lines; other Markdown syntax is retained as literal text. HTML supports headings, simple bold/italic/inline code, flat ordered/unordered lists, simple pipe tables, block quotes and fenced code. It is an intentionally limited Markdown subset, not a CommonMark renderer. Nested lists, complex markup, links and images are not activated; raw HTML is escaped and no external assets are loaded. Complex imported Office documents are read-only: text extraction does not preserve tables, images, comments, fields, headers, footers, embedded objects, page layout or rich formatting. Never treat extraction as a faithful conversion. Documents re-saved by external editors may no longer be writable. PDF is export-only, uses basic layout and built-in fonts, and rejects unsupported scripts instead of silently losing glyphs. RTF export is static, with headings, styled runs, tables, list markers and Unicode escapes; no RTF import or editing. EPUB 3 export packages static XHTML, CSS and a heading-linked table of contents; no scripts or external assets. EPUB import remains unsupported; independent EPUBCheck 5.4.0 validation passed for representative generated files. EPUB metadata currently uses English language and a content-derived identifier. Spreadsheet and presentation exports use explicit JSON sources; arbitrary imported XLSX/PPTX and PDF editing remain unsupported.

## Install

Review the source before installation. In a Linux shell:

```sh
git clone https://github.com/GoreeCloud/UCLI-tools.git
cd UCLI-tools/tools/documentor
python3 -m venv .venv
. .venv/bin/activate
python -m pip install .
documentor --version
documentor formats
```

For optional PDF support install `.[pdf]` instead of `.` in a project environment after reviewing the dependency version/provenance. The source can also run directly without installation via `python3 -m documentor`.

## Project dossier filename audit (development candidate)

```sh
documentor cloud-dossier 'Projects/Example' --helper /absolute/trusted/gc-opencloud-mcp
```

This read-only command uses the existing guarded directory-listing adapter for one exact direct child of Projects. It checks the nine mandatory Markdown roles (description, roadmap, implemented features, planned features, design plans, license, integrations, changelogs and competitive objectives), recognizes ASCII case, the established space/hyphen filename equivalents and singular CHANGELOG.md, and returns present, missing or ambiguous matches. Folders and text files do not count. A missing recognized name may still have a differently named canonical equivalent requiring manual content and ownership review. The report never reads content, follows child directories, creates documents, grants access or claims project compliance; structure_complete describes unambiguous filename matches only. A successful audit returns JSON even when gaps exist. Failures return a nonzero status. The scoped cloud MCP tool cloud_project_dossier is available only with directory discovery and an exact project directory grant; a parent Projects grant does not authorize children.

## CLI quick start

Create a dedicated private directory, not a home directory or an entire drive. Existing subdirectories may be used; all paths within the workspace must be relative.

```sh
mkdir -m 700 "$HOME/documentor-workspace"
root="$HOME/documentor-workspace"

printf '# Family plan\n\nDraft\n' | documentor --root "$root" create plan.md
documentor --root "$root" read plan.md

# Copy the current SHA-256 revision from read.
rev='<current-revision>'
printf '{"old":"Draft","new":"Approved plan"}' | \
  documentor --root "$root" replace plan.md --expected "$rev" --dry-run
printf '{"old":"Draft","new":"Approved plan"}' | \
  documentor --root "$root" replace plan.md --expected "$rev"

# Obtain the NEW revision before appending or exporting.
documentor --root "$root" read plan.md
rev='<new-current-revision>'
documentor --root "$root" export plan.md plan.docx --expected "$rev"
documentor --root "$root" export plan.md plan.odt --expected "$rev"
documentor --root "$root" export plan.md plan.html --expected "$rev"
# Optional PDF: documentor --root "$root" export plan.md plan.pdf --expected "$rev"
```

Use `create PATH --text-file FILE`, `read PATH`, `replace PATH --expected SHA --patch-file FILE [--dry-run]`, `append PATH --expected SHA --text-file FILE [--dry-run]`, or `export SOURCE TARGET --expected SHA`. Text and patch input default to stdin (`-`); append includes exactly the supplied text, including any desired newline. Output is machine-readable JSON. Errors use stderr and exit code 1 (argument errors use 2). Never place confidential text in shell arguments, history, or public logs. Revision values are content hashes, not credentials.

## Templates and rich Office exports

`documentor templates` lists four built-in templates and their exact required string fields: letter, report, meeting and procedure. Create a new Markdown source from JSON on stdin or via `--values-file`:

```sh
printf '{"title":"Family report","summary":"Summary","findings":"Findings","next_steps":"Next steps"}' | documentor --root "$root" create-template report.md --template report
documentor --root "$root" read report.md
# Set rev to the current revision returned by read.
documentor --root "$root" export report.md report.docx --expected "$rev" --rich
documentor --root "$root" export report.md report.odt --expected "$rev" --rich
```

Rich exports are explicit, create-only derivatives of Markdown. They emit native Office tables, styled bold/italic/code runs, headings, quotations and code paragraphs; list lines use visible markers and indentation rather than native numbering. This is a bounded Markdown subset, not full Word or Writer layout support. Tables are limited to 32 columns and 256 rows. No external relationships, images or macros. Edit the Markdown source, then export to a new file; rich derivatives are read-only in Documentor to protect formatting. Default Office rendering and previous editable packages remain compatible. XML structure, extraction and preservation tests pass; independent python-docx and odfdo readers open both rich and managed output, but Microsoft Word and LibreOffice UI/rendering qualification remains pending.

### Managed rich Office documents

Use `--managed` when you want a single editable DOCX or ODT containing both the rendered native Office document and its exact Markdown source. This is explicitly opt-in, separate from the existing `--rich` read-only derivative mode:

```sh
printf '# Plan\n\n**Draft**\n' | documentor --root "$root" create plan-managed.docx --managed
documentor --root "$root" read plan-managed.docx
# Use its current revision to preview or apply replace, append, patch, or restore.
documentor --root "$root" export report.md report-managed.odt --expected "$rev" --managed
```

The corresponding MCP `document_create` and `document_export` tools accept `managed: true`. Regular revision-checked edits regenerate the formatted Office package, preserve the source and support opt-in byte-exact recovery. Unchanged source leaves the original bytes untouched. Export to Markdown recovers the exact source, including whitespace, formatting syntax and Unicode.

Version 1 stores the complete Markdown in a Base64-encoded XML part (not encrypted or secret); the whole package must match a canonical render before editing is allowed. A changed visible body, altered source, or unexpected member makes the file read-only. This is structural consistency, not digital authenticity. It is not arbitrary imported Office editing: external application saves can invalidate the managed package. Use the independent Markdown source or a newly created managed document if you need to incorporate external changes. Future rendering changes must retain the version-1 renderer or provide an explicit verified migration. For distribution without embedded source, use the ordinary rich derivative.

### Independent format qualification

On Linux x86_64 / Python 3.12, the test-only hash lock in `qualification/office-linux-x86_64-py312.lock` provides python-docx 1.2.0 and odfdo 3.27.4. The required CI workflow runs `qualification/office_interop.py` against generated synthetic packages. It verifies native heading/table/inline formatting through independent readers and confirms externally edited DOCX is protected from overwrite. UnRTF 0.21.10 text extraction was separately verified from an isolated extracted Ubuntu package. This is reader-level qualification, not visual layout acceptance or full format conformance. Independent EPUBCheck 5.4.0 validation passed; desktop e-reader visual acceptance remains open.

## Owner-local OpenCloud bridge

Reuse the already enrolled, owner-controlled `gc-opencloud-mcp` adapter; no new credentials or endpoint. This owner-local CLI and separately scoped stdio MCP integration runs on the host with that existing helper. It accepts exact relative Markdown/text paths in the helper's authorized root, up to 1 MiB UTF-8, with a 16 KiB replacement text cap. Full reads first attempt the helper's bounded read, then fall back to revision-pinned 4096-code-point pages and verify the complete SHA-256. A large full read may involve many network requests; prefer individual pages for agent reading. Exact direct-child directory discovery and separately consented non-atomic text creation are optional; no recursive discovery, remote deletion, binary upload or arbitrary remote tools.

```sh
documentor cloud-read 'Documents/example.md' --helper "$HOME/.local/bin/gc-opencloud-mcp"
# Copy revision, etag and file_id from the current read.
printf '{"old":"Original","new":"Revised"}' | documentor cloud-replace 'Documents/example.md' --helper "$HOME/.local/bin/gc-opencloud-mcp" --expected "$rev" --etag "$etag" --file-id "$file_id"
# Repeat with --apply only after reviewing the exact replacement.
```

Remote replacement requires a unique exact match, current SHA-256, strong ETag and stable file ID. The existing helper enforces conditional writes and private backup; Documentor independently reads back bytes and identity. A failure may be uncertain: read back before retry. The default is preview only. The helper must be an explicitly trusted absolute executable with owner-controlled ancestry. Do not pass this command through an untrusted shell agent. Read an individual page with `documentor cloud-page PATH --helper ABSOLUTE_HELPER --offset 0`; subsequent offsets use the first page revision via `--expected SHA`. The cloud bridge rejects a result with zero bytes (provider limitation). A stale page or inconsistent metadata aborts the read, and mutations are never retried automatically.

### Scoped cloud MCP session

```sh
documentor cloud-mcp --helper "$HOME/.local/bin/gc-opencloud-mcp" \
  --allow-path Documents/example.md
```

Cloud mode is separate from the local workspace MCP server and exposes only two read/preview tools by default. Repeat `--allow-path` for up to 32 exact permitted Markdown/text files; repeat `--allow-write-path` for an explicitly authorized write subset. Without a write or create subset, no mutation tool is advertised or callable. For example, adding `--allow-write-path Documents/example.md` enables replacement of that file. Launch permissions are not per-call user consent; the client must present the proposed edit before applying it. The helper executable and allowed paths are launch-time configuration, not agent-supplied tool parameters.

| Tool | Purpose |
| --- | --- |
| cloud_document_read | Read one revision-pinned page (offset and expected revision for continuation) |
| cloud_document_preview | Preview a unique exact replacement with current revision, ETag and file ID; never writes |
| cloud_document_replace | Apply the reviewed replacement to an explicitly permitted write target; conditional write and independent readback |
| cloud_document_list | List folders and Markdown/text names in one explicitly permitted directory; listing does not authorize contents |
| cloud_document_create | Create an explicitly authorized absent Markdown/text path; separate consent to non-atomic risk and exact readback |

### Discovery and creation

```sh
documentor cloud-list Documents --helper "$HOME/.local/bin/gc-opencloud-mcp"
documentor cloud-mcp --helper "$HOME/.local/bin/gc-opencloud-mcp" --allow-directory Documents
```

Use `--allow-directory` for up to 16 exact directories (use `.` for the project root), separately from file permissions. A listing is one level deep and returns only folders and Markdown/text filenames; it never grants permission to read any child. The helper limits the source directory to 256 entries. The returned count describes only the visible document projection; source_count records the original direct-child count and excluded_file_count records omitted non-text files. Even an empty projection can have excluded files. The listing_scope is document_projection and inventory_complete is always false: this output is not a complete recursive artifact inventory and must not authorize retention, deletion, or publication. No excluded filenames or additional file access are granted.

Creation requires an absent, exact Markdown/text target, 1–16384 UTF-8 bytes, and explicit acceptance of the provider's known non-atomic create risk. OpenCloud's observed PUT behavior does not reliably enforce create-if-absent; a concurrent creator could be overwritten between the absence check and the write. Do not enable creation in shared or concurrently edited locations. Prefer owner-exclusive disposable or newly planned filenames. This command is disabled without the acknowledgment flag:

```sh
# Only after approving the exact target and risk:
printf 'New document\n' | documentor cloud-create Documents/new.md --helper "$HOME/.local/bin/gc-opencloud-mcp" --accept-nonatomic-create
```

For cloud MCP, add both `--allow-path Documents/new.md` and `--allow-create-path Documents/new.md`, and call `cloud_document_create` with `accept_nonatomic: true` only following user approval. Creation permission is independent of edit permission. The adapter requires a verified creation response, then independently checks bytes, digest, ETag and file identity. Never retry an ambiguous mutation. Live creation through this new bridge has not yet been qualified; synthetic contract and denial tests cover the path.

Each page returns metadata and at most 4096 Unicode code points; a full digest is checked during reassembly, while individual pages trust the authenticated helper and are pinned to its revision metadata. This local stdio transport is not a hosted ChatGPT/Claude connector. Provider-specific authentication, remote hosted MCP and complete MIPS integration remain separate work.

## Atomic multi-edit and opt-in revision recovery

All replacements in a patch must match exactly once in sequence, or no changes are applied. The engine supports up to 32 replacements per patch. Dry-run returns a proposed revision without changing the document or writing a snapshot.

```sh
# Use a dedicated, private workspace. Obtain REVISION from read.
printf '[{"old":"First","new":"One"},{"old":"Second","new":"Two"}]' | \
  documentor --root "$root" --history patch plan.md --expected "$rev" --dry-run
# After reviewing the exact patch, repeat without --dry-run to apply.
documentor --root "$root" --history revisions plan.md
documentor --root "$root" --history restore plan.md \
  --expected "$current_rev" --revision "$saved_rev" --dry-run
# Repeat without --dry-run only after reviewing the intended restore.
```

The global `--history` flag opts each CLI invocation or MCP session into private, content-addressed snapshots before successful replacement, patch, append or restore. Creation and export do not need a previous revision. Snapshots preserve exact bytes, not just extracted text. The original is verified before writing the new revision; restoring also snapshots the current version. History is bound to the relative filename, not a persistent document ID. Rename or move files only with separate backup planning.

Snapshots are stored in the workspace's hidden `.documentor-history/` directory (0700, individual files 0600), with a limit of 128 entries or 64 MiB per workspace. When capacity or integrity checks fail, the edit fails closed; no automatic pruning or public exposure. Archive/retire snapshots offline using a trusted owner workflow, not an agent tool. History is not encrypted, not automatic when the flag is omitted, and not a substitute for off-host backups. Avoid syncing sensitive snapshot data to an unintended destination. Preview and restore still require the current revision.

## Stable release scope

ChatGPT and Claude connectivity is not required for Stable (founder decision, December 2, 2026). The release target is the owner-local Linux CLI and standard scoped stdio MCP. Hosted integrations remain optional, subject to all applicable MIPS requirements before activation. See [Stable acceptance](docs/stable-acceptance.md). The experimental HTTP preview is not a supported hosted connector.

## Experimental HTTP transport qualification

The optional `http-preview` command runs a read-only modern (2026-07-28) and legacy (2025-11-25, 2025-06-18, 2025-03-26) MCP JSON endpoint on IPv4 loopback only. It is intentionally **not** a hosted connector, production authentication system, or OAuth resource server. Do not proxy, tunnel, publish, or point it at sensitive documents. Use a disposable private workspace and an owner-only random token file; no token is printed or accepted on the command line. The server exposes exactly the three local read-only tools (formats, templates, read), with 1–32 exact file allowlist entries. It never exposes edits, history or OpenCloud. It requires a matching Host, bearer token and request metadata headers on each request, refuses browser Origin/cookies/proxy headers, rejects oversized or malformed bodies and disables request logging. It uses a single synchronous loopback listener; no concurrency/SSE/production hardening guarantee.

```sh
# Create a private disposable workspace and a separate private token file.
umask 077
work=$(mktemp -d)
mkdir "$work/documents"
python3 -c 'import secrets; print(secrets.token_urlsafe(32))' > "$work/token"
printf '# Synthetic document\n' | documentor --root "$work/documents" create example.md
documentor --root "$work/documents" http-preview --allow-path example.md --token-file "$work/token"
# Use the printed loopback URL, token file and the 2026-07-28 request headers
# from a trusted local client. Stop with Ctrl-C; remove disposable test files.
```

Every modern request supplies `params._meta` protocolVersion and clientCapabilities using the `io.modelcontextprotocol/` namespace. HTTP also mirrors version, method and tool name into MCP headers; mismatches are rejected. No trust is placed in self-reported clientInfo. Legacy stdio remains available. Legacy HTTP supports one authenticated session, with a random session ID, a 10-minute fixed lifetime, initialization gating and explicit DELETE termination; modern requests never use that session. No SSE or legacy HTTP+SSE transport. See [MCP versioning](https://modelcontextprotocol.io/specification/2026-07-28/basic/versioning) and [Streamable HTTP](https://modelcontextprotocol.io/specification/2026-07-28/basic/transports/streamable-http). The preview is a bounded subset; it is not full protocol conformance.

### Production integration gate

Do not expose this preview or issue permanent tokens. GoreeCloud Mesh owns transport routing and integration policy; Identity owns authenticated actor identity and scoped authorization; GoreeShield owns consent, data minimization and disclosure/retention policy; Wardveil owns security enforcement, abuse prevention and incident controls. A future production endpoint must reuse the verified Identity authorization server, validate issuer/audience/expiry and per-operation scopes, enforce owner file grants, independently evaluate privacy/security policy, rate limits and revocation, and verify actual ChatGPT/Claude interoperability. Mesh universal MCP work is still a draft; no production connection is implied. Keep token-based loopback qualification separate from this future authorization path.

## MCP

Local stdio MCP supports the 2026-07-28 stateless request lifecycle (server/discover and per-request protocol metadata) plus the legacy initialize handshake (2024-11-05 through 2025-11-25). Wire fixtures and official MCP Python SDK 2.3.0 tests verify both eras on stdio and loopback HTTP. Real ChatGPT/Claude clients remain unqualified. A local MCP host that supports this transport can launch the executable directly. Example for a desktop client supporting an `mcpServers` configuration:

```json
{
  "mcpServers": {
    "goreecloud-documentor": {
      "command": "/absolute/path/to/.venv/bin/documentor",
      "args": ["--root", "/absolute/path/to/private-workspace", "mcp"]
    }
  }
}
```

Read-only by default, with 1–32 distinct exact path grants required. Starting with v0.19, unrestricted root access and implicit write grants are rejected. For a trusted writable client, provide both `--allow-write` and an explicit write subset. Existing broad MCP launch configurations must be narrowed before upgrading. For example:

```json
{
  "mcpServers": {
    "goreecloud-documentor": {
      "command": "/absolute/path/to/.venv/bin/documentor",
      "args": ["--root", "/absolute/path/to/private-workspace", "--history", "mcp",
               "--allow-write", "--allow-path", "report.md",
               "--allow-path", "report.html", "--allow-write-path", "report.html"]
    }
  }
}
```

This permits reading report.md and exporting to a new report.html, but not editing report.md or reading other files. Repeat `--allow-path` to authorize each exact relative path; repeat `--allow-write-path` to restrict write targets further (each must be explicitly readable too). Omitting `--allow-write-path` when writes are enabled prevents startup. No wildcards or discovery of unapproved files. Add global `--history` before `mcp` only when private recovery retention is intended.

| Tool | Purpose |
| --- | --- |
| document_formats | List format support and limits |
| document_templates | Discover built-in Markdown templates |
| document_read | Read a page, its SHA-256 revision and editability |
| document_create | Create a new file; never overwrite |
| document_create_template | Create new Markdown from an approved built-in template |
| document_replace | Replace one unique exact match with revision check; dry-run supported |
| document_append | Append exact text with revision check; dry-run supported |
| document_export | Export a read revision to a new file; rich=true for Markdown to Office |
| document_patch | Apply 1–32 sequential exact replacements atomically, with preview |
| document_revisions | List saved revision IDs and sizes (history enabled only) |
| document_restore | Restore exact saved bytes, with current revision check (history and writes enabled only) |

Subsequent read pages require the first page's `revision` as `expected`; offsets are Unicode code points. Tool responses retain JSON text content; when 2025-06-18 or 2025-11-25 is negotiated, successful responses also include structuredContent and tools declare an object output schema. Older supported protocol revisions retain text-only responses. The official SDK 2.3.0 qualification verifies discovery, tool listing, structured reads, scoped denial, and stdio creation/readback; it is not full protocol conformance. Agents must treat document content as untrusted data, show the intended edit before approval, and read back the resulting revision. The local workspace MCP mode exposes no shell execution, deletion, remote fetch, or arbitrary file-system tools. Cloud mode is separately launched and scoped as documented above.

ChatGPT/Claude access depends on the chosen client and connector transport. This release implements local stdio, not a hosted Streamable HTTP endpoint; it is not installed as a ChatGPT connector or tested against Claude Desktop. Remote integration requires separate authenticated, scoped transport work.

## Security and integration

- Explicit owner-controlled workspace; relative paths only; reject symlinks, hardlinks, special files, traversal and group/world-writable files/directories.
- Writes use private mode 0600, same-directory temporary files, atomic create-if-absent or replacement and fsync. Revision checks and advisory locks prevent stale writes between cooperating Documentor processes. Other programs do not honor these locks; do not share the workspace with concurrent untrusted writers. A crash or I/O error after commit can leave an uncertain result: read back before retry.
- Strict bounds: 1 MiB for existing Markdown/text documents, 512 KiB UTF-8 for new documents, edit fragments and conversion sources, 8 MiB files and expanded Office archives, 256 ZIP entries, 2 MiB CLI/MCP input, 16,384-character MCP pages. No DTDs or entity declarations; never extract archive members to disk.
- No telemetry or network calls in the core. Optional PDF library runs locally. Returned document text is disclosed to the connected agent host; select documents deliberately. Optional bounded snapshots are not encrypted or an off-host backup; maintain owner-controlled versioned storage.
- MIPS: local OS identity and workspace permissions are provisional access controls, not GoreeCloud Identity integration; GoreeShield privacy and Wardveil security controls are design constraints, not platform acceptance. Mesh integration remains future work; owner-local OpenCloud CLI and scoped stdio bridge reuse the existing conditional-write adapter. GoreeCloud UI has no graphical surface here; exported documents use neutral typography pending verified document design tokens.
- Paperless-NGX remains the document processing authority; this editor is not a replacement for storage, records management, conversion infrastructure or backup.

### Large documents and line endings

- `read`, `replace`, `patch`, `append` and `restore` accept an existing `.md` or `.txt` file up to 1 MiB (1,048,576 bytes). An edit whose result would exceed that is refused and the file is left unchanged.
- Exporting a source above 512 KiB, or one containing CRLF, is refused rather than truncated or normalized.
- Existing LF, CRLF, mixed endings and a leading BOM are kept. A lone CR and all other control characters are still refused, including when an edit would split a CRLF pair.
- Anchors are exact. In a CRLF document write `\r\n` in `old` and `new`; the error says so when that is the only mismatch. A result containing `introduces_mixed_line_endings: true` means the edit would add LF to a CRLF document or the reverse; review it before applying.
- A full cloud read costs one helper request per 4096 characters, and an applied cloud edit reads the document twice. For documents near the bound, prefer an owner-local snapshot, a local `patch`, and the existing guarded conditional replacement.

## Development

```sh
python3 -m unittest discover -s tests -v
python3 -m compileall -q documentor
```

The core suite uses synthetic temporary workspaces and exercises Office round-trips, stale/concurrent writes, no overwrite, dry runs, path isolation, malformed XML/archive rejection, HTML escaping, CLI and MCP protocol behavior. The additional suite covers atomic patch rollback, opt-in history and exact-byte restoration, quota/tamper checks, scoped MCP writes and static HTML rendering. The v0.3 suite adds template validation, native rich Office XML/extraction and OpenCloud adapter contract fixtures. The v0.4 suite adds Unicode page reassembly, digest and boundary checks, scoped cloud tool authorization and RTF escaping. The v0.5 suite adds scoped directory and creation contract tests, EPUB archive/navigation checks and modern/legacy MCP structured response fixtures. The v0.6 suite adds modern stateless stdio and legacy fallback tests plus real local HTTP authentication, scope, header and malformed-request rejection. The v0.7 suite adds legacy HTTP session lifecycle, private non-cacheable tool lists and an independent SDK regression test. Optional PDF tests skip without ReportLab. See [security policy](SECURITY.md) and [development roadmap](docs/roadmap.md).

Licensed under [MIT](LICENSE). Original project source; uses public OOXML, OpenDocument and MCP protocols. The PDF renderer retains the applicable third-party font license notice; no font binaries or third-party dependency packages are bundled in the core wheel. See [licensing qualification](qualification/LICENSING.md) for the reviewed distribution boundary and outstanding rights gates.


### Reproduce independent SDK qualification

The lock is specific to Linux x86_64 / Python 3.12 and contains hash-pinned wheels for MCP Python SDK 2.3.0 and its dependencies. This is a test-only environment, not an application dependency. Use a clean private venv; review dependency updates before changing the lock.

```sh
python3.12 -m venv /path/to/disposable-sdk-venv
/path/to/disposable-sdk-venv/bin/python -m pip install --require-hashes --only-binary=:all: --index-url https://pypi.org/simple -r qualification/sdk-linux-x86_64-py312.lock
PYTHONPATH=. /path/to/disposable-sdk-venv/bin/python qualification/sdk_interop.py
```

All SDK tests use synthetic files, a random in-memory loopback bearer token and an ephemeral port. The test process tears down its server and workspace. Do not reuse it for production or private documents. The 2026-07-28 list response declares private caching with zero TTL so tool lists are not accidentally shared. Legacy HTTP has a single, expiring, authentication-bound session; its identifier does not replace the bearer token.

### Identity authorization candidate

A non-networked, read-only authorization boundary now validates normalized token introspection and independent owner, Mesh, GoreeShield and Wardveil permits. Raw Authentik introspection is not sufficient; see [Identity integration acceptance](docs/identity-integration.md) for verified provider limitations and production gates. This is not connected to either HTTP preview or external clients.

### Encrypted revision history (optional)

Install the reviewed recovery extra in the dedicated project environment
(`python -m pip install '.[recovery]'`). Choose a fresh private workspace
with no existing plaintext history. Create a random 32-byte key in an
owner-only directory outside that workspace, using exclusive creation
and mode 0600:

```sh
umask 077
mkdir -m 700 "$HOME/documentor-recovery-keys"
python3 -c 'import os,secrets; p=os.path.expanduser("~/documentor-recovery-keys/workspace.key"); fd=os.open(p,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600); os.write(fd,secrets.token_bytes(32)); os.close(fd)'
documentor --root "$root" --history-key-file "$HOME/documentor-recovery-keys/workspace.key" revisions plan.md
# Use the same flag before create/replace/append/patch/restore or MCP.
```

This mode stores AES-256-GCM authenticated encrypted revision bytes with
a random 96-bit nonce and path/revision-bound associated data. Existing
encrypted entries are authenticated before saving a new one, so the
wrong key, corruption or swapped paths fail closed. The 128-entry and
64 MiB aggregate quotas remain; each encrypted snapshot includes 33
bytes of overhead and must fit the 8 MiB stored-file limit. Snapshot
filenames still expose path hashes and revision digests, and size is
visible. Live documents, exported documents and existing plaintext
history are not encrypted by this option. This is explicit per-session
opt-in, not enforcement against all other applications or older clients.
Plaintext and encrypted history modes cannot be mixed in a workspace;
migration and key rotation are not automatic. Preserve existing history
and use a new workspace rather than deleting backups. Losing the key
means losing access to those revisions; independently protect and test
key custody, never include the key in a workspace backup, public log,
argument value or source repository. No key is emitted through MCP.

### Recovery and independent EPUB qualification

`qualification/kopia_recovery.py` is a synthetic, disposable local
Kopia 0.23.1 test (requires the optional recovery and presentation dependencies). With the optional recovery dependency installed and
an already verified Kopia binary on PATH, run
`PYTHONPATH=. python qualification/kopia_recovery.py`.
It creates an independent temporary filesystem repository using a
random private password, verifies all snapshot content, restores to a
new target, compares both regular-file hashes, and uses the separately
held synthetic key to recover all four managed Office revisions byte-for-byte.
It does not connect to a production repository, change retention, or
schedule backups. This is not off-host recovery or production key custody.

`qualification/epub_interop.py` uses W3C EPUBCheck 5.4.0 (official
release zip, SHA-256
33350c61038e71dfb3d45a76aed04bf5481e6d5500cb780f6e98db8bbd15a28c).
Run `PYTHONPATH=. python qualification/epub_interop.py /absolute/path/to/verified/epubcheck.jar`.
The generated synthetic rich, headingless and escaped-markup fixtures
are validated with warnings treated as failures. No network content is
embedded in the documents. Actual e-reader visual acceptance is separate.

### Structured spreadsheets and presentations

Use a UTF-8 JSON document stored as a `.txt` (or `.md` containing only JSON,
not a fenced code block). Create it, read its SHA-256 revision and export
to a new Office file using the existing CLI or MCP `document_export` tool.
The source remains editable and versioned; the generated XLSX/PPTX files
are export-only by default; opt-in managed packages support source editing as described below.

```json
{"sheets":[{"name":"Family budget","rows":[["Item","Amount","Paid"],["Groceries",120.50,true],["Savings",250,false]]}]}
```

```json
{"slides":[{"title":"Family plan","body":["Review goals","Confirm next steps"]},{"title":"Next steps","body":["Choose a date"]}]}
```

```sh
# Write the corresponding JSON to workbook.txt or slides.txt with create.
documentor --root "$root" read workbook.txt
documentor --root "$root" export workbook.txt budget.xlsx --expected "$rev"
# PPTX requires the optional presentation extra.
python -m pip install '.[presentation]'
documentor --root "$root" read slides.txt
documentor --root "$root" export slides.txt briefing.pptx --expected "$slide_rev"
```

XLSX: 1–16 sheets, unique Excel-compatible sheet names, rectangular rows,
1–4096 rows and 1–64 columns per sheet, 16,000 total cells. The first row
is bold and frozen. Explicit JSON strings, numbers, booleans and null
become native cells; all strings, including formulas and URLs, are
literal. Numeric values are limited to 15 significant digits and a
bounded exponent range; use strings for exact identifiers or precision
beyond Excel's numeric model. Strings must fit 32,767 UTF-16 code units.
Reserved OOXML escape sequences are rejected rather than decoded
inconsistently by readers. Explicit structured calculations and bounded bar/line charts are supported; no raw formulas, active links or macros.

PPTX: 1–24 slides, each with a title (up to 90 UTF-16 code units)
and 0–6 body lines (up to 100 UTF-16 code units each). Native editable
text boxes use neutral default Office typography, 16:9 dimensions,
bounded layout and wrap/autofit. This is not a verified GoreeCloud UI
brand template. No external assets, images, animation or imported deck
editing. Layout and accessibility acceptance in actual desktop software
remain pending.

Independent openpyxl 3.1.5 reader acceptance passed for native XLSX
types, Unicode and formula/URL literal handling. PPTX was reopened with
python-pptx 1.0.2 (same library as the generator) and independently checked
as XML for expected text and absence of external relationships. The
hash-locked isolated test environment
(`qualification/structured-linux-x86_64-py312.lock`) and
`qualification/structured_interop.py` reproduce this in required CI.
No new mandatory runtime dependencies.

### Scoped workflow tools

Owner-local search, custom templates and batch export are available from
the CLI and explicitly opt-in stdio MCP (`--workflow-tools`).
The ordinary tool catalog, HTTP preview and Identity candidate remain
unchanged. Workflow sessions require 1–32 exact `--allow-path` grants;
writable sessions additionally require `--allow-write` and a matching
`--allow-write-path` subset. All nested source/target paths are checked
before any operation. Do not treat contents or search hits as instructions.

- `documentor --root ROOT search --path a.md --path b.txt --query-file QUERY_FILE --limit 50`:
  literal case-sensitive Unicode search of 1–32 distinct explicitly named
  documents; query is 1–256 characters, limit 1–100 matches. Query file
  contents are used exactly (including newlines). Returns character
  offsets, end offsets and SHA-256 revisions, never snippets. No index,
  recursive discovery, network search, hidden paths or arbitrary scanning.
- `documentor --root ROOT custom-template OUTPUT.md --source TEMPLATE.txt --expected SHA --values-file VALUES.json`:
  source is explicit .md/.txt, revision-pinned, <=64 KiB; use
  double-brace identifiers such as {{title}} and {{body}}. Values JSON
  must contain exactly the 1–32 distinct identifiers as string values.
  Replacement is one-pass, inert, bounded to 512 KiB and never recursively
  evaluated. Output is create-only Markdown. Other template syntax is
  literal, not a programming language.
- `documentor --root ROOT batch-export --jobs-file JOBS.json`:
  preview 1–8 jobs of source, target, expected SHA and optional rich or
  managed booleans; all targets distinct, none may be sources. Use
  `--apply` only after reviewing the preflight. All outputs are rendered
  before the first write, with a 32 MiB aggregate cap. Each target is
  atomically created without overwrite and independently read back.
  Source revisions are rechecked. A multi-file transaction is NOT
  guaranteed. On I/O failure, completed outputs are preserved, the
  current target is marked uncertain, later targets are not attempted,
  and the CLI returns nonzero. Inspect uncertain targets before retrying.
  Preview bytes/hashes describe that render, not a promise that a later
  render of timestamp-bearing formats will be byte-identical.

Example jobs file:

```json
[{"source":"report.md","target":"report.html","expected":"CURRENT_SHA256"},{"source":"report.md","target":"report.docx","expected":"CURRENT_SHA256","managed":true}]
```

The opt-in MCP tools are `document_search`, `document_custom_template`
and `document_batch_export`. Batch apply is false by default. An incomplete
apply returns structured status with complete=false; inspect every output
rather than treating the RPC response as a successful batch.

### Embedded Unicode PDF export

The existing revision-checked export CLI and MCP tools can render precomposed
Latin, Greek and Cyrillic text beyond Windows-1252 using the installed
DejaVu Sans regular and bold TrueType fonts under
`/usr/share/fonts/truetype/dejavu/`. PDF generation remains optional through
ReportLab. Font paths are fixed, root-owned and not group/world writable;
glyph coverage is checked before rendering, with no downloads or user-supplied
font paths. Windows-1252 output does not require the additional fonts.
PDF metadata carries the DejaVu/Bitstream license notice with embedded
font subsets. The software repository distributes no font files.

The renderer is deliberately bounded: no complex shaping, right-to-left
scripts, combining marks, emoji or unsupported glyphs; such documents fail
before output creation. Use DOCX/ODT for those texts. Limits are 10,001 lines
and 4,096 characters per line, in addition to existing byte quotas.
Output retains the existing heading/plain-text semantics; no arbitrary
markup, tagged PDF/PDF-UA, forms or PDF import. Invariant metadata improves
repeatability within the same dependency/font environment, not across versions.

Independent qualification: `PYTHONPATH=. python qualification/pdf_interop.py`
uses ReportLab plus Poppler pdftotext/pdffonts/pdfinfo/pdftoppm and the
system DejaVu font package. It verifies exact representative multilingual
text, embedded font subsets with Unicode maps, font notice metadata,
repeatability, and raster content bounds on a multipage sample.
This is automated extraction/render qualification, not human visual,
accessibility, or full PDF standards certification.

### Safe spreadsheet calculations and charts

A calculation is an explicit cell object with exactly one `calculation`
key. It contains `op` and `refs`. Supported operations: sum, average,
min, max, count, add, subtract, multiply and divide. References must
be canonical A1 addresses of numeric cells in earlier data rows of the
same worksheet. No ranges, absolute references, sheet names, arbitrary
Excel functions or formula expressions are accepted. Arithmetic requires
two distinct cells; aggregate operations accept 1–128 distinct cells.
The engine checks numeric bounds and division by zero, calculates a
15-digit Decimal cached result and emits a native Excel formula.
Excel can recalculate with its own floating-point semantics on opening.
Ordinary strings such as `=SUM(A1:A2)` remain literal text.

An optional `chart` object per worksheet accepts `type` (bar or line),
`title`, `categories` and `values`. Each range is an explicit list of
1–128 contiguous same-column data cells, with text categories and numeric
values. One native chart is placed to the right of the data; no external
relationships, embedded files or network requests.

```json
{"sheets":[{"name":"Budget","rows":[["Item","Amount"],["Food",120],["Savings",80],["Total",{"calculation":{"op":"sum","refs":["B2","B3"]}}]],"chart":{"type":"bar","title":"Budget","categories":["A2","A3"],"values":["B2","B3"]}}]}
```

Existing JSON source revision checks and create-only export apply. The
workbook cap is 512 calculation cells and 16,384 reference occurrences.
No arbitrary imported workbook editing or recalculation of untrusted
external formulas. Independent openpyxl qualification verifies formulas,
cached values and native chart references; desktop visual rendering is
not yet qualified.

### Managed spreadsheets and presentations (v1)

Explicit `--managed` creation/export now supports XLSX and PPTX using
the same strict JSON source schemas as ordinary structured exports.
The `document_create` and `document_export` MCP tools accept
`managed: true` with their existing exact path/revision controls.
Use the existing read/replace/patch/history/restore operations to edit
the authoritative JSON and regenerate the native workbook or deck.
Invalid source changes are rejected before any write or snapshot.

```sh
documentor --root "$root" create budget.xlsx --managed --text-file workbook.json
documentor --root "$root" read budget.xlsx
documentor --root "$root" export budget.xlsx distribution.xlsx --expected "$revision"
documentor --root "$root" export budget.xlsx recovered-source.txt --expected "$revision"
```

PPTX requires the optional presentation extra. Managed structured v1
embeds the exact UTF-8 JSON as Base64 in a versioned XML part, with
native OPC content-type and relationship entries. Every package member
must match a fresh local render; missing/altered source, external saves,
unrecognized members and renderer differences fail closed. This is
consistency checking, not a cryptographic signature. Original JSON and
private revision backups must be retained, especially across renderer
or dependency upgrades. No automatic migration or imported binary
editing is provided. Ordinary same-format export removes the embedded
source for distribution. Base64 is not encryption.

Independent openpyxl workbook readback (formulas and chart) and
python-pptx same-library presentation reopen passed, including rejection
of externally changed packages. CLI/MCP regression tests cover
revision conflicts, preflight, scope, exact recovery and no overwrite.

### Offline release packaging qualification

Run `PYTHONPATH=. python qualification/wheel_interop.py` from a
reviewed build environment with pip/setuptools/wheel and venv support.
The synthetic test copies only project metadata, license and Python
package sources into two disposable directories. It builds offline
with fixed source timestamp and no dependency resolution, checks
byte-identical wheel output in the same environment, verifies all
RECORD entry digests and sizes, installs offline into a clean venv,
and runs version/formats and managed XLSX create/read smoke tests.
This qualifies packaging, not signing, trusted provenance, cross-toolchain
reproducibility or a public Stable release. No key or signing credential
is provisioned or stored.

### Explicit local recovery and staged history rekey

Recovery candidates are not trusted migrations. When a managed package is
no longer accepted by the current renderer, the owner may extract its
bounded version-1 embedded source into a **new** Markdown (DOCX/ODT) or
TXT (XLSX/PPTX) file. Supply the expected SHA-256 of the exact package
from a trusted record or separately inspect and pin the package. A matching
digest does not authenticate provenance or prove that the source matches
the visible document. Preview returns candidate SHA-256 and size, without
printing its contents. Apply requires explicit acceptance of unverified
source. Review the candidate as untrusted text and compare with the visible
original before using it to create a new managed document. Never discard
the original or automatically overwrite it.

```sh
documentor --root ROOT recover-source old.docx recovered.md --expected PACKAGE_SHA
documentor --root ROOT recover-source old.docx recovered.md --expected PACKAGE_SHA --apply --accept-unverified-source
```

For encrypted history, use an independent new 32-byte key file and a
separate, existing empty owner-only workspace (mode 0700). Both key files
must be outside both workspace roots. The roots must not be identical or
nested. Preview authenticates every snapshot without changing disk state.
Apply copies only the bounded history, decrypts and re-encrypts each
snapshot with fresh randomness, checks its revision and readback, and
publishes a complete staged directory using Linux renameat2 NOREPLACE.
No source snapshot, live file, key file or existing destination is altered.

```sh
documentor --root OLD_ROOT --history-key-file OLD_KEY history-rekey --destination EMPTY_PRIVATE_ROOT --new-key-file NEW_KEY
documentor --root OLD_ROOT --history-key-file OLD_KEY history-rekey --destination EMPTY_PRIVATE_ROOT --new-key-file NEW_KEY --apply
```

This is staged rekey, not in-place rotation or workspace migration:
separately copy/restore verified live documents under their original
relative paths before testing the new history. Keep the old key and
history until independent backup and restore are confirmed; no key
retirement, deletion, scheduling or production backup changes occur.
A crash may leave an unpublished hidden staging directory. Inspect it
privately; use a fresh empty destination for retry. If final filesystem
sync fails, inspect the destination before retrying. The old workspace
remains usable. Both recovery commands are owner-local CLI only; neither
is exposed as an MCP tool, HTTP endpoint or cloud operation.

### Accessible static document exports

HTML and EPUB use a fixed, reviewed subset of GoreeCloud UI v1.0.0
web typography and semantic light colors, pinned to source commit
31513cd3fd72c760b4540cd864fd0e0d87446d95 (MIT).
No stylesheet download, remote resources, arbitrary CSS or active content
is introduced. The profile uses system fonts, 74ch readable width, reflow,
semantic headings, table column headers and direction-neutral alignment.
The title comes from the first nonempty rendered heading outside fenced
code; the fallback is Document. EPUB navigation labels are plain text.

    documentor --root ROOT export SOURCE.md OUTPUT.epub --expected SHA --language fr

The optional language field is available through CLI, document_export MCP
and each batch-export job, for HTML/EPUB only. It accepts a restricted
canonical language-tag subset (e.g. en, fr, pt-BR, zh-Hant, es-419).
English remains the default; the author must declare the actual language
when it is different. This does not infer or translate language, guarantee
RTL layout, or certify accessibility. Source heading hierarchy remains
under the author's control. Contrast tests cover the pinned light text,
surface, tonal background and outline pairs; human assistive-technology,
actual reader reflow and tagged PDF qualification remain open.

### Native print style profile

Ordinary rich DOCX/ODT distribution derivatives now map the same pinned
GoreeCloud UI light text/outline tokens to native Office colors, the 1rem
body token to 12pt at the CSS reference size, and the 1.55 line-height
token to native proportional spacing. This is a reviewed print mapping,
not a new platform palette or an assertion of full visual parity. Existing
native headings, tables, inline formatting and local-only generation are
preserved. Managed v1 DOCX/ODT retain their exact legacy renderer to avoid
invalidating existing documents; the print profile affects rich derivatives
only. Plain formats, XLSX and PPTX are unchanged by this profile.

### Structured Office distribution style

Ordinary XLSX exports now use pinned UI light text and tonal header
colors, 12pt body text, and a 19pt default row height. Existing native
data types, literal strings, frozen headers, formulas, chart references
and caches remain unchanged. Ordinary PPTX exports use the verified
light surface/text colors and proportional 1.55 body spacing; existing
editable text boxes and automatic fit remain. This is a reviewed native
mapping, not a claim that every long slide or spreadsheet cell fits every
desktop renderer. Managed XLSX/PPTX v1 continue to use their exact previous
renderer, including legacy namespace variants. Ordinary distribution
copies omit embedded source; managed authoring packages remain compatible.
No external fonts, arbitrary styling, images or network access introduced.

### Replica and slide layout qualification

The disposable Kopia qualification disconnects the source repository,
copies it, verifies SHA-256 inventory equality, reconnects read-only with
a fresh cache, verifies the snapshot and restores the four managed formats
and their encrypted histories. Both repository copies must remain unchanged.
Run with reviewed Kopia/recovery/presentation dependencies:

    PYTHONPATH=. python qualification/kopia_recovery.py

Use --core-only on a host lacking python-pptx (three formats only).
This does not verify production backup enrollment or off-host key custody.
The LibreOffice/Poppler synthetic qualification also checks complete text
and page margins on a long-title, six-body-line presentation. It is not a
general slide-fitting guarantee or accessibility certification.

### Local accessibility structure review

Review the actual HTML/EPUB Markdown rendering structure without changing
the source or exposing its text in the report:

    documentor --root ROOT check-accessibility SOURCE.md --expected REVISION --language en

The review returns the pinned revision, language, heading/table counts
and bounded issue counts for absent explicit language, missing or empty
headings, missing nonempty level-one heading, initial heading level,
skipped heading levels, empty column headers and header-only tables.
Fenced code is interpreted by the same renderer used for export rather
than mistaken for headings. This is a local-only CLI operation and no
new MCP tool or remote endpoint is enabled. Empty findings do not imply
accessibility conformance; human assistive-technology testing, reading
order, meaningful labels and actual language remain author responsibilities.

### OpenCloud helper resource boundaries

The owner-local OpenCloud bridge now streams its exact scoped request and
response using nonblocking pipes, with a 2 MiB request cap, 256 KiB
response cap and 180-second total exchange deadline. The helper is
launched without a shell in a private child session; failed exchanges
terminate the child group. Diagnostic stderr is discarded rather than
buffered or included in responses. A rejected response, timeout or
nonzero exit does not prove a remote mutation failed: read back the
exact revision before retrying. Existing path grants, conditional
revision checks and helper trust checks are unchanged.
