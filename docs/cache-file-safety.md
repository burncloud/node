# Digest-cache entry safety (D14/D21/D22)

The native client's resumable cache is a writable local content-addressed
store, not a general directory traversal or file sharing mechanism. A
stale or misplaced filesystem alias at a digest cache path must not
cause the downloader to truncate, overwrite, use or publish a different
file just because the cache path looks correct.

The digest-lock file, P2P partial data, piece bitmap, saved table, HTTP
prefix, finished-cache read, and local resource-task record are opened
without following leaf symlinks or reparse points and checked on the same
opened handle before reading or writing. Unix rejects non-regular
entries, multiply linked files and a different effective owner; native
Windows rejects reparse points and multiply linked files using the safe
lock-pinned WinAPI information wrapper. A linked immediate cache
directory is also refused. Creation is non-truncating and no permissions
are rewritten. Normal single-link cache/checkpoint files keep their
existing format and are independently rehashed on reuse as before.

The independently pinned P2P route validates existing relevant entries
under the digest lock before peer discovery or payload, including the
legacy sidecars for the experimental piece geometry. An unsafe entry
preserves files for inspection, does not cause automatic repair or
registry fallback, and records typed local failure when the local task
can be safely identified. An unsafe lock itself refuses before a task
starts. Diagnostics do not export a path, ticket, address or raw file
content. The explicit registry route also checks its existing mutable
entries before payload and refuses an unsafe prefix before truncation;
an already authorized registry manifest lookup is a separate action.

The checks protect against incorrect existing cache entries and
cooperating Node operations. They are not a sandbox against another
process running as the same owner, a privileged local adversary, or a
concurrent arbitrary external filesystem mutation. They do not establish
cross-account authentication or a physical storage fault result.

Tests use a new isolated temporary directory and a synthetic unrelated
sentinel file. They exercise hardlinked sidecars on both native OSes,
ordinary checkpoint retention, Unix symlink/FIFO/linked directory refusal,
and an actual receive-only local daemon with a valid test seed: no peer
dial, payload or model registration and the sentinel is unchanged.
No real owner data or credential is accessed.
