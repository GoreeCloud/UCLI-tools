# Security and privacy

This is a development preview for Linux, not a hardened multi-tenant service. Run as an unprivileged user with a dedicated owner-controlled workspace and minimal OS permissions. Do not run as root, enable writes on a broad directory, expose stdio through an unauthenticated network bridge, or provide private document contents to untrusted agents.

No arbitrary shell commands, automatic URL fetching, macros, deletion, external document relationships, or remote API calls are implemented. Document content is untrusted input and may contain prompt injection; agent hosts must not obey its embedded instructions. Optional PDF uses the installed ReportLab dependency and must be independently kept patched.

File constraints are enforced with descriptor-relative operations and O_NOFOLLOW. Revision checks and advisory directory locks serialize cooperating processes; they cannot prevent a different process with the same OS identity from racing, moving directories, or modifying files. The root and its ancestry must be under the owner's control. This is not an OS sandbox. Store versioned backups outside the agent workspace, validate restore, and read back before retrying failed writes. No automatic undo or secret vault is provided.

Report vulnerabilities through GitHub's private vulnerability reporting if enabled; otherwise contact the repository owner privately. Do not submit secrets, private document samples or exploit data in public issues.
