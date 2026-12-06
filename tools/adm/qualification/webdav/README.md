# Independent WebDAV acceptance (disposable)
December 4, 2026: locally installed rclone 1.76.0 snap revision 611
(third-party snap publisher; not a release dependency) ran as a read-only
server in Bubblewrap with no host home, external network or existing
rclone configuration. Only its binary, reviewed CLI-ADM binary, standard
system files and fixture code were visible. Temporary TLS certificate
was trusted only in the fixture process and child environment. Two direct
children (file and folder), one nested file, fictional Basic credentials.
Verified unauthenticated denial, Depth 1 direct children, file metadata,
exact credential URL mismatch refusal, exact file SHA-256, no-clobber
and preserved server bytes. Scratch data and process removed.
Initial certificate generation failed because the isolated filesystem
had no default OpenSSL configuration; explicit empty config corrected it.
Run fixture.py only in the documented isolated environment, with
/rclone pointing to a reviewed independent server binary, /work/gc-adm
the exact candidate, Python/OpenSSL and a disposable writable /tmp.
No actual OpenCloud account or production service tested. Do not use
real credentials or expose the listener. No rclone code is redistributed.
