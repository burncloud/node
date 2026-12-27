BurnCloud Node - Native Windows x64 CPU portable candidate

This is a portable CPU candidate for native Windows 11 x64 (no WSL,
Docker, Python, administrator privileges, or GPU runtime required).
It is NOT a signed installer or an approved production release.

1. Verify the ZIP SHA-256 against a trusted distribution receipt.
2. Extract all files to a new local directory that you own. Do not run
   from the ZIP preview. Keep the two notice files with the executable.
3. Open a regular Windows terminal in that directory:
       .\burncloud.exe check-cpu
       .\burncloud.exe serve
4. Open http://127.0.0.1:11434/ui in your browser, unless the console
   reports a different loopback address. The UI can recommend, import,
   verify and run local GGUF models and show inference results.
5. Stop the server with Ctrl+C before replacing or removing this folder.

The application listens on local loopback only. No automatic startup,
service installation, firewall changes or account credentials are needed.
The model directory is separate from this executable; by default it is
.burncloud/models under the current user's home directory (an existing
legacy .olama/models store may be reused). Set BURNCLOUD_MODELS explicitly
to use a separate owned directory. Removing the portable candidate does
not delete model data. Do not manually delete data you want to keep.

For the first official release, use a separately authenticated and versioned
distribution. The embedded manifest and checksums establish consistency,
not publisher authenticity, GPU support, or a production SLA.
