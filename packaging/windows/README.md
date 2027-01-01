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

## First-edition signed release packaging preparation

`setup-release.nsi` is the separately reviewed, per-version ordinary-user
release template. The historical test-only templates and their exact pins are
unchanged. The release template requires explicit signing-stage approval and
an independently pinned signer/verifier wrapper; native NSIS 3.11-1 controls
exercise real compiler failures at both uninstaller and outer Setup stages
with an inert callback. No signature, successful customer Setup, or installer
execution is asserted by those controls. Keep all failed output quarantined.

Use `scripts/prepare-windows-release-payload.ps1` with an independently pinned
signing record to verify the signed runtime natively and prepare the exact
new payload. The structural helper refuses executable changes outside the
certificate table, alignment padding and checksum, and binds the separately
reviewed release README and compiler notices. This is not signature proof on
its own. The native wrapper performs actual verification in the same
invocation; signer/SDK/tool versions are operator-controlled.

The release template uses a fixed per-user `BurnCloud-Node\versions\<version>`
slot, version-specific HKCU and Start menu entries. Each package write and version-specific registration operation is
checked before the launcher can become visible; all seven registration values
are read back. The shortcut is built in the isolated slot, then moved to its
version-specific Start menu path as the final activation step. A failed or
interrupted pre-activation step does not replace a working older shortcut or
launch it. An explicit uninstall withdraws that version's launcher before
removing its package files and retains its uninstaller if registration removal
fails. Failed staging is preserved for investigation, not automatically deleted.
The version-specific
shortcut explicitly invokes `serve --open-ui`; it launches the default browser
only after a successful local server startup. The installer itself never starts
a service or browser. It refuses existing
slots, arbitrary `/D` paths and non-ordinary checked roots, does not launch
Node or alter firewall/drivers, and deletes only its named package files
on explicit uninstall. There is no automatic update/rollback service or
claim against hostile same-user concurrent filesystem editing. Real signed
first-install, exact version transition, approved rollback and uninstall
acceptance remain required. See [release.md](../../docs/release.md) and
[Console handoff](../../docs/console-release-handoff.md).
