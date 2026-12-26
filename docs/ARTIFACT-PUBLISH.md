# Upload a build within the three-file limit

`ucli artifact publish` puts one build into its product folder on OpenCloud and moves the oldest build to the
OpenCloud Trash when the folder is already full. It previews first and stops at any doubt. Linux only, development preview.

## Commands

    ucli artifact publish-plan CONFIG PLATFORM PRODUCT FILE
    ucli artifact publish CONFIG PLATFORM PRODUCT FILE PLAN_SHA256 --apply
    ucli artifact publish-status CONFIG PLATFORM PRODUCT
    ucli artifact publish-resolve CONFIG PLATFORM PRODUCT --apply
    ucli artifact publish-log CONFIG --apply

1. `publish-plan` reads every file in the folder and shows what would be uploaded, moved to Trash and kept.
2. `publish` needs the `plan_sha256` from that preview. Without `--apply` it only previews again. If the folder or the
   file has changed since, it refuses and you make a new plan.
3. Use `-` as FILE to bring a folder back to three files without uploading anything.

The product folder must already exist. Put a folder name with a space in quotes, such as `"System Manager"`. All of these commands exit 1 when something needs attention.

## What it does

- Copies the build to a private folder, so every later step uses the same bytes.
- Reads the build order from the files. For an APK this is the package name and version code inside the APK; a
  `buildN` in the file name must agree. Other files need one `buildN` in the name, or one `X.Y.Z`
  version, with an optional stage: `-dev.N`, `-alpha.N`, `-beta.N` or `-rc.N`. Stages count in that order, and a version
  without a stage comes last.
- Saves a checked recovery copy of the oldest build, moves that build to Trash, uploads the new one, then reads the
  whole folder again. The folder never holds a fourth file.
- Prints the name, build or version, size, SHA-256 and time. With an [upload log](#upload-log) it also
  writes them there. It never edits a product's own record.

Recovery copies stay in the state folder until the next successful upload that removes a build from the same product.

## What it refuses

- a build that is not newer than every build in the folder, or has the same number or the same content
- two different apps, two version styles, checksum files, subfolders, or a stage without a number, such as `1.0.0-dev`
- two files with the same version, even when the commit in the name differs
- an app signed with a different key than the newest build in the folder, or without a v2 or v3 signature
- removing a build listed in `protected_sha256`
- files that are empty or over 64 MiB, and file names with spaces
- a second upload to the same product while one is running or unresolved

## Upload log

Set `log_folder` in the configuration to keep one shared log of every upload. It must be an existing folder in the same
storage, outside the artifact folder. Each month gets its own Markdown document, such as `2026-12.md`, with the newest
entry first: the time, the product folder, the uploaded file and every file that went to Trash, each with its build or
version, size and SHA-256.

- The entry is saved on the publishing computer before the upload is closed, and sent afterwards. If the storage cannot
  be reached, the result says `"log": {"status": "waiting"}` and the upload still counts. The next upload sends it, or
  run `publish-log --apply`. Without `--apply` it shows what is waiting.
- The document is replaced only if nobody changed it since it was read. Changes by others are kept, and an entry is
  never written twice.
- If the layout was changed so that the command cannot find its place, it leaves the document alone and the entries wait.
- `entry-not-saved` means the upload worked but its entry could not be saved, for example because the disk is full. Add
  that entry by hand.

## Signing key of an Android app

Android refuses to update an installed app when the signing key changes. The preview reads the certificate inside the
APK and compares it with the newest build in the folder. If they differ, it shows a `warning` and `publish --apply`
stops before anything is moved or uploaded.

If you change the key on purpose, add the new certificate's SHA-256 to `approved_signers` in the configuration. The
preview shows it as `certificate_sha256`. The warning stays, but the upload can go ahead. A key change that Android
itself accepts through signing lineage is also reported as different.

This only reads which certificate is **named**. It does not prove that the signature is valid or where the build came
from, so reports still say `signature_checked: false`. Check both before uploading, for example with
`apksigner verify --print-certs`.

## If an upload is interrupted

The result says `uncertain`. Do not upload again. Wait two minutes and run `publish-status`:

| Status | Meaning | Next |
| --- | --- | --- |
| `finished` | Everything arrived; only the reply was lost | `publish-resolve --apply` |
| `not-started` | The folder is unchanged | `publish-resolve --apply`, then a new plan |
| `stopped-before-upload` | The oldest build is in Trash, the new one was not uploaded | `publish-resolve --apply`, then a new plan |
| `needs-a-person` | The folder does not match the plan | Look at the folder; nothing is changed for you |

`publish-resolve` only closes the unfinished record. It never uploads, removes or restores a file.

## Setup

Run it on **one** publishing computer for each storage. OpenCloud 9.1.1 ignores "only if unchanged" on uploads and
removals, and the lock works on that computer only. Nothing else may write to the product folder during an upload.

To send builds from another computer, see [upload over SSH with a limited key](ARTIFACT-UPLOAD-GATE.md).

It needs a compatible owner-installed `gc-services` storage helper (0.3.13-dev or newer for files over 32 MiB) in `~/.local/bin`, which holds the sign-in. The
configuration never contains a password. Save it with mode 0600:

    {
      "schema_version": 1,
      "dav_root": "/dav/spaces/SPACE_ID/GoreeCloud",
      "artifact_folder": "Artifacts",
      "helper_sha256": "SHA-256 of the reviewed helper",
      "state_dir": "/home/you/.local/share/ucli-publish",
      "protected_sha256": [],
      "approved_signers": [],
      "log_folder": "Records/Artifact Uploads"
    }

`approved_signers` and `log_folder` may be left out. Without `log_folder` no log is kept. `state_dir` must be a real local folder with mode 0700. It holds the lock, the unfinished-upload record and the recovery
copies. Do not place it on a network folder.
