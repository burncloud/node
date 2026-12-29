# Historical native Windows CPU setup pilot

This is **test-only packaging**, not an installer offered to customers or a formal
release. It does not rebuild Node, CUDA, or the native Windows GGUF backend.

The no-build workflow uses the exact previously verified #104 and #106 native Windows portable artifacts. Their CPU-pilot receipts are verified; the #106 bytes also completed the separate physical CUDA pilot. The installer test itself is CPU-only and does not assert GPU placement. Both are semantic version 0.3.2, with different immutable
binary digests. The build tool verifies original ZIPs, the runtime/pilot
receipt, exact PE and payload bytes, and a pinned freely redistributable NSIS
compiler. It builds native x64 GUI setup programs with an `asInvoker` manifest.
The native test must execute under a separate standard user on an isolated
GitHub-hosted Windows VM, not on a personal machine.

Each unsigned pilot installs to a distinct, fixed user-only
`%LOCALAPPDATA%\BurnCloud-Node-Installer-Pilot\<candidate-digest>` directory,
adds a current-user Start menu shortcut and uninstall entry, and rejects an
existing candidate or arbitrary installation path. It does not automatically
launch anything, install a service, change a firewall, modify any certificate
store or download anything while installing. Uninstallation names only known
package files; it never recursively deletes other directories or models.
A failed staging directory is left inspectable rather than indiscriminately
deleted. Hostile same-user path races require separate hardening before release.

The intended test covers first install, offline first-run provisioning via the installed Node of the separately pinned official b13799 Windows CPU engine archive (not embedded in Setup), model import and true CPU embedding,
side-by-side historical candidate install, CPU inference with preserved model
files, removal of the newer candidate, manual rollback to the earlier one,
and deletion of only package-owned files; the official external engine and model files must retain the same bytes across the manual transition. A same-candidate overwrite, arbitrary
destination override and tampered payload are rejected. The native controls also
require rejection of preexisting root/candidate directory junctions during both
installation and uninstallation, without touching the target or metadata.
These are fixed-path controls, not proof against concurrent hostile path races.
Two same-semver
historical builds do **not** prove automatic updates or true cross-version
release rollback.

Formal release remains blocked until the actual publisher supplies trusted
signing and timestamp evidence for the exact signed installer, embedded
executable and uninstaller; package provenance and all native acceptance gates
must be tied to the immutable release source. The temporary unsigned historical
pilot is never a release substitute. See `docs/release.md`.

Tooling is separate from the Rust runtime. Authoring uses the open-source NSIS
script format and zlib compression. See the [NSIS license](https://nsis.sourceforge.io/License)
and [ordinary-user execution level reference](https://nsis.sourceforge.io/Reference/RequestExecutionLevel).
