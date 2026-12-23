# Upload a build over SSH with a limited key

`ucli artifact publish` runs on one publishing computer. `tools/artifact-gate` lets another computer send a build there
and run the upload, with an SSH key that can do nothing else. Linux only, development preview.

| File | Runs on | What it does |
| --- | --- | --- |
| `gate.py` | the publishing computer | The forced command of the key. Accepts six fixed requests: `put`, `plan`, `publish`, `status`, `resolve`, `version` |
| `send.py` | the computer with the build | Sends the file, then asks for the preview or the upload |

## Use

    send.py plan PLATFORM PRODUCT FILE
    send.py publish PLATFORM PRODUCT FILE PLAN_SHA256
    send.py status PLATFORM PRODUCT
    send.py resolve PLATFORM PRODUCT

`plan` changes nothing in the product folder. `publish` needs the `plan_sha256` from it. All rules of
[the upload command](ARTIFACT-PUBLISH.md) still apply.

## Limits

- No shell, terminal, forwarding or other command. A request can name a product and a file name, never a path.
- A file is accepted only when its size and SHA-256 match. At most 32 MiB each and six waiting files.
- A waiting file is removed after a successful upload, or by the next `put` after one day.
- The key can still upload a build that the upload command accepts. Protect it like any other access.
- The log on the publishing computer has the time, result and accepted request. A refused request is not written out.

## Setup

1. Set up [the upload command](ARTIFACT-PUBLISH.md#setup) with its configuration in `~/.config/ucli/artifact-publish.json`.
2. Copy `gate.py` to a private folder on the publishing computer.
3. Create a new key on the sending computer, for this purpose only.
4. Add one line to `authorized_keys` on the publishing computer. Use the sending computer's private network address:

       from="ADDRESS",restrict,command="/usr/bin/python3 -I -B /home/you/PRIVATE_FOLDER/gate.py" ssh-ed25519 PUBLIC_KEY NAME

5. On the sending computer, save `~/.ssh/ucli-upload-gate.conf` with a host named `upload-gate`: its address, user, key
   file, `IdentitiesOnly yes`, `StrictHostKeyChecking yes` and `ForwardAgent no`.

To remove the access, delete that line and the key.
