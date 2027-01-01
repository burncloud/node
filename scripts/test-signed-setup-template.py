#!/usr/bin/env python3
"""Actual pinned NSIS compile-time *failure* controls. Never signs or executes a PE.

Only inert synthetic payload bytes and an inert local callback are used. The
successful-wrapper case is deliberately absent; no unsigned candidate is
produced as an approved release. The compiler is supplied by the separately
verified public tool packages, not arbitrary downloaded tooling.
"""
import argparse
import json
import os
import pathlib
import subprocess
import tempfile

ROOT = pathlib.Path(__file__).resolve().parent.parent
SOURCE = ROOT / 'packaging/windows/setup-release.nsi'
FILES = ('burncloud.exe', 'README.txt', 'THIRD-PARTY-NOTICES.txt',
         'WINDOWS-THIRD-PARTY-NOTICES.txt', 'runtime-manifest.json',
         'SHA256SUMS', 'NSIS-NOTICES.txt')


def check_publication_order(source):
    def section(name):
        return [line.strip() for line in source.split(f'Section "{name}"\n', 1)[1].split('SectionEnd', 1)[0].splitlines()
                if line.strip() and not line.lstrip().startswith(';')]

    install = section('Install BurnCloud Node')
    register = (
        ('Str', 'DisplayVersion', '"${RELEASE_VERSION}"'),
        ('Str', 'Publisher', '"BurnCloud"'),
        ('Str', 'InstallLocation', '"$INSTDIR"'),
        ('Str', 'UninstallString', r"""'$\"$INSTDIR\Uninstall.exe$\"'"""),
        ('DWORD', 'NoModify', '1'),
        ('DWORD', 'NoRepair', '1'),
        ('Str', 'DisplayName', '"${DISPLAY}"'),
    )
    expected = ['ClearErrors', 'SetOverwrite off', r'SetOutPath "$INSTDIR"', 'IfErrors failed']
    for name in FILES:
        expected.extend([f'File "${{PAYLOAD}}/{name}"', 'IfErrors failed'])
    expected.extend([r'WriteUninstaller "$INSTDIR\Uninstall.exe"', 'IfErrors failed'])
    for kind, key, value in register:
        expected.extend([f'WriteReg{kind} HKCU "${{REGKEY}}" "{key}" {value}', 'IfErrors failed'])
    for kind, key, value in register:
        observed = f'"{value}"' if kind == 'DWORD' else value
        expected.extend([f'ReadReg{kind} $0 HKCU "${{REGKEY}}" "{key}"',
                         'IfErrors failed', f'StrCmpS $0 {observed} 0 failed'])
    expected.extend([r'CreateShortCut "$INSTDIR\StartMenu.pending.lnk" "$INSTDIR\burncloud.exe" "serve --open-ui"',
                     'IfErrors failed', r'IfFileExists "$INSTDIR\StartMenu.pending.lnk" +2',
                     'Goto failed', r'IfFileExists "$SMPROGRAMS\${SHORTCUT}" failed',
                     r'Rename "$INSTDIR\StartMenu.pending.lnk" "$SMPROGRAMS\${SHORTCUT}"',
                     'IfErrors failed', r'IfFileExists "$SMPROGRAMS\${SHORTCUT}" +2',
                     'Goto failed', 'SetErrorLevel 0', 'Goto done',
                     'failed:', 'SetErrorLevel 12', 'Quit', 'done:'])
    assert install == expected, 'release activation must be last, after guarded payload and verified registration'
    for line in (r'!define REGKEY "Software\Microsoft\Windows\CurrentVersion\Uninstall\BurnCloud-Node-${RELEASE_VERSION}"',
                 r'!define SHORTCUT "${DISPLAY}.lnk"',
                 r'!define DISPLAY "BurnCloud Node ${RELEASE_VERSION}"',
                 r'InstallDir "$LOCALAPPDATA\${ROOTNAME}\versions\${RELEASE_VERSION}"',
                 r'StrCmp $INSTDIR "$versionsRoot\${RELEASE_VERSION}" path_ok',
                 r"""System::Call 'kernel32::CreateDirectoryW(w "$INSTDIR",p0)i.r0'""",
                 'StrCmp $0 0 collision'):
        assert line in source, 'fixed version slot or collision check changed'


    uninstall = section('Uninstall')
    assert uninstall[:5] == ['ClearErrors', r'Delete "$SMPROGRAMS\${SHORTCUT}"',
                             r'IfFileExists "$SMPROGRAMS\${SHORTCUT}" un_failed',
                             r'Delete "$INSTDIR\StartMenu.pending.lnk"',
                             r'IfFileExists "$INSTDIR\StartMenu.pending.lnk" un_failed'], \
        'withdraw the version-specific launcher before any package-file removal'
    i = uninstall.index('DeleteRegKey HKCU "${REGKEY}"')
    assert uninstall[i:i+3] == ['DeleteRegKey HKCU "${REGKEY}"', 'IfErrors un_failed',
                               r'Delete "$INSTDIR\Uninstall.exe"'], \
        'retain the uninstaller if per-version registration removal fails'


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--makensis', type=pathlib.Path, required=True)
    ap.add_argument('--nsisdir', type=pathlib.Path, required=True)
    args = ap.parse_args()
    compiler = args.makensis.resolve(strict=True)
    nsisdir = args.nsisdir.resolve(strict=True)
    # Only the pinned fixture tool environment and synthetic callback values.
    env = {'PATH': '/usr/bin:/bin', 'LANG': 'C', 'NSISDIR': str(nsisdir),
           'SOURCE_DATE_EPOCH': '946684800'}
    assert subprocess.check_output([compiler, '-VERSION'], env=env, text=True,
                                   timeout=10).strip() == 'v3.11-1'
    source = SOURCE.read_text(encoding='utf-8')
    check_publication_order(source)
    for token in ('RequestExecutionLevel user', 'Target amd64-unicode',
                  'SetOverwrite off', 'SetShellVarContext current',
                  'CreateDirectoryW', 'WriteUninstaller',
                  '"$versionsRoot\\${RELEASE_VERSION}"'):
        assert token in source, token
    for line in source.splitlines():
        stripped = line.strip().lower()
        assert not stripped.startswith(('exec ', 'execshell ', 'nsisdl::', 'inetc::'))
        assert 'rmdir /r' not in stripped and ' hklm ' not in stripped
    with tempfile.TemporaryDirectory(prefix='bc-synthetic-setup-') as t:
        root = pathlib.Path(t)
        payload = root / 'fixture payload'
        payload.mkdir()
        for name in FILES:
            (payload / name).write_bytes(b'MZ inert synthetic fixture; never execute\n')
        log = root / 'callback.log'
        callback = root / 'inert signer callback'
        callback.write_text('''#!/bin/sh
set -eu
case "${2:-}" in uninstaller|setup) ;; *) exit 99;; esac
[ "$#" -eq 2 ] && [ -f "$1" ] && [ "$(head -c 2 "$1")" = MZ ] || exit 98
printf '%s\\n' "$2" >> "$BC_TEST_CALLBACK_LOG"
[ "$2" != "$BC_TEST_FAIL_ROLE" ] || exit 17
# Inert: NEVER signs, invokes a service, executes a PE, or changes the PE.
exit 0
''', encoding='ascii')
        callback.chmod(0o700)
        cases = [
            ('no-approval', None, True, 'uninstaller', []),
            ('denied-approval', '0', True, 'uninstaller', []),
            ('missing-wrapper', '1', False, 'uninstaller', []),
            ('failed-uninstaller', '1', True, 'uninstaller', ['uninstaller']),
            ('failed-setup', '1', True, 'setup', ['uninstaller', 'setup']),
        ]
        results = []
        for name, approval, has_wrapper, fail_role, expected in cases:
            output = root / f'{name}-synthetic-failed.exe'
            log.write_text('', encoding='ascii')
            command = [str(compiler), '-WX', '-V2', '-DRELEASE_VERSION=0.3.2',
                       f'-DPAYLOAD={payload}', f'-DOUTPUT={output}']
            if approval is not None:
                command.append(f'-DRELEASE_SIGNING_APPROVED={approval}')
            if has_wrapper:
                command.append(f'-DSIGNER_WRAPPER={callback}')
            command.append(str(SOURCE))
            result = subprocess.run(command, env={**env, 'BC_TEST_CALLBACK_LOG': str(log),
                                    'BC_TEST_FAIL_ROLE': fail_role}, text=True,
                                    capture_output=True, timeout=45)
            seen = log.read_text(encoding='ascii').splitlines()
            assert result.returncode != 0, f'{name}: a failed signing stage returned success'
            assert seen == expected, (name, seen, result.stderr[-1200:], result.stdout[-1200:])
            if not expected:
                assert not output.exists(), f'{name}: an unauthorized output was created'
            results.append({'case': name, 'compiler_nonzero': True, 'callback_roles': seen})
    print(json.dumps({'result': 'pass', 'scope': 'actual compiler failure controls with inert synthetic callback only; no signature, installer execution or release', 'compiler': '3.11-1', 'publication_order_source_check': 'pass', 'cases': results}, indent=2))


if __name__ == '__main__':
    main()
