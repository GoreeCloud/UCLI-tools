# Artifact folder limit check

`ucli artifact audit` counts the files in every product folder and reports any folder over the three-file limit.
It reads folder listings only. It never opens, hashes, moves or deletes a file, and it has no `--apply` option.

    ucli artifact audit /absolute/path/to/Artifacts

The folder must be laid out as `<Platform>/<Product>/`. The platforms and the limit come from the
[retention policy](ARTIFACT-RETENTION-POLICY.md).

## Results

| Exit code | Output | Meaning |
| --- | --- | --- |
| 0 | JSON with `"ok": true` | Every product folder is within the limit |
| 3 | JSON with `"ok": false` | At least one finding needs a person. Trying again does not help |
| 1 | Error message only | The check could not finish. Treat the state as unknown, not compliant |

The first version of this command used 1 for both. Update any job that treats 1 as a finding.

| Finding | Meaning |
| --- | --- |
| `over-limit` | More than three files, counting subfolders, checksum files and hidden files. `count` is the number over |
| `nested-folder` | The product folder has subfolders |
| `loose-entry` | A file or link sits outside a product folder |
| `unknown-platform` | A top-level folder is not a listed platform |
| `unsupported-entry` | A link or special file is inside a product folder. Links are not followed |

The output has platform and product folder names and counts. It never has file names.

The check stops with an error if the folder is missing, unreadable, reached through a link as its last part, has no
known platform or has no product folder. It also stops above 4,096 entries or 16 levels instead of giving a partial count.

It does not check builds, checksums, signatures or which files are the newest three. A person still decides what to remove.

## Run it every day (Linux, systemd user service)

Replace `ARTIFACT_FOLDER` with your absolute path.

    # ~/.config/systemd/user/ucli-artifact-limit.service
    [Unit]
    Description=Read-only artifact folder limit check
    StartLimitIntervalSec=1h
    StartLimitBurst=3

    [Service]
    Type=oneshot
    ExecStart=%h/.local/bin/ucli artifact audit "ARTIFACT_FOLDER"
    Restart=on-failure
    RestartSec=5min
    RestartPreventExitStatus=3
    TimeoutStartSec=10min
    UMask=0077
    NoNewPrivileges=yes
    Nice=10
    CPUQuota=25%
    MemoryMax=192M
    TasksMax=16

    # ~/.config/systemd/user/ucli-artifact-limit.timer
    [Unit]
    Description=Daily read-only artifact folder limit check

    [Timer]
    OnCalendar=*-*-* 10:40:00
    RandomizedDelaySec=10min
    Persistent=true

    [Install]
    WantedBy=timers.target

The job tries again up to twice when the check could not finish, for example when a network folder is briefly offline.
A real finding exits 3 and is not retried. Either way the service stays failed, and `systemctl --user --failed` lists it. The result is in `journalctl --user -u ucli-artifact-limit.service`.
This command sends no notification.
