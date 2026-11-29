# Changelog

All notable changes to tlsLibHunter will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).
This file starts at 0.2.9; earlier versions are documented only in git history.

## [0.4.2]

### Added
  - **`discover --baseline SECONDS`** — samples an idle period first ("Keep the
    app idle ..."), then the interaction period ("Use the app now ...").
    Candidates owning a socket whose inode was not seen in the baseline get
    `net:new-after-baseline` (with root per PID, without root per
    UID-attributed socket) and rank first within their role. With root, such
    new sockets count on **any** non-loopback remote port (`net:tcp:<port>`,
    `net:udp-connected:<port>`) and their PIDs are fd-scanned; without a
    baseline the 443/853 filter is unchanged. API:
    `discover(..., baseline=0.0, on_phase=None, root_style=None)`.
  - **`Profile.gaps`** — additive field of `tlslibhunter.profile/1`
    (`[{"code", "detail"}]`, empty by default; older profiles still load):
    `no_root`, `fd_visibility_incomplete`, `maps_unavailable`,
    `socket_table_unavailable`, `foreground_unavailable`. Printed as
    "discovery incomplete: ..." in the table and included in `--json`.
  - **PID-safe identity** — with root, each attributable candidate's
    `/proc/<pid>/stat` starttime is read in the same root call as its maps
    (`Candidate.starttime`, optional `ProcessEntry.starttime`; additive in the
    profile).
  - **`su 0` root style** — `detect_root_style()` returns `su-c`, `su0`
    (`su 0 sh -c '...'`) or None; `as_root(cmd, style="su-c")`. The style is
    used for every root read (`/proc/net`, fd scan, maps).

### Changed
  - Merging samples: when a process name reappears as a different instance
    (new pid, or new starttime), the newer instance replaces the `net:` /
    `tls_lib:` evidence instead of merging it, so a socket of one instance
    never confirms a TLS library of another. Other evidence is still merged.
  - `discover --watch` reports `process_restarted` when the pid **or** the
    starttime changes.
  - `--all-processes` (Android) scans related processes in discovery's order:
    attributable candidates of a single-sample `discover` first, then the
    remaining related processes; falls back to the previous order on any
    discovery failure.
  - The TLS-library maps read now also carries `/proc/<pid>/stat`
    (`build_maps_scan_script(pids, with_stat=True)`; the default script is
    unchanged).

### Fixed (on-device testing, Pixel 5 / Android 14)
  - **Isolated processes and app zygotes are no longer candidates** —
    processes with an isolated app id (90000–99999, e.g. Chrome's
    `:sandboxed_process0` renderers) and `<pkg>_zygote` never network; they
    were listed as `target` because their name prefix matched. They are now
    skipped before role assignment unless they hold a socket of their own
    (root, per PID); UID-attributed sockets do not count.
  - **Role `target` only for the main process** — only the process named
    exactly like the target package is `target`; its `pkg:xyz` processes are
    `sibling` (with `same_uid` when they share the target's UID). Isolated
    processes no longer contribute to the target UIDs. `gate_packages_from(
    candidates, target_package=None)` keeps the target package first even when
    only its siblings run.
  - **`foreground_host` tied to the target's task** — discovery now reads the
    task headers of `dumpsys activity activities` too
    (`handoff.ACTIVITIES_COMMAND`). Another app's resumed activity counts as a
    hand-off (delegate, `foreground_host` + `handoff:task_root`) only if its
    task (`t<id>` → `Task{... #<id> ...}`) was started by the target
    (`I=<pkg>/...`, else the affinity of `A=[<uid>:]<affinity>`). A leftover
    foreground app (e.g. the Google app from an earlier Gemini session) no
    longer becomes a delegate of Chrome. If the task cannot be parsed (older
    dumpsys), the previous behaviour is kept and a `foreground_unverified` gap
    is recorded.

## [0.4.1]

### Fixed
  - `discovery/tls_libs.py` was missing from the 0.4.0 package (excluded by
    `.gitignore`).

## [0.4.0]

### Added
  - **`tlsLibHunter discover <app>`** (Android) — finds the processes that
    carry an app's TLS traffic without attaching Frida: samples the device
    (`ps`, `pm list packages -U`, `/proc/net/{tcp,tcp6,udp,udp6}`, `dumpsys`)
    for `--duration` seconds every `--interval` seconds and prints each
    candidate with its role and evidence, or with `--json` / `--write-profile`
    a capture profile (schema `tlslibhunter.profile/1`: gate packages, process
    patterns, device fingerprint, versionCode, candidates).
    - **Topology**: roles `target`, `sibling` (same app UID), `delegate`,
      `sdk_sandbox` and `shared_system` (GMS, Play Store, ...).
    - **Socket ownership**: with root, sockets are attributed per PID through
      the socket inode → PID map from `/proc/<pid>/fd` (`net:tcp:443`,
      `net:udp-connected:443`, ...); without root only per UID
      (`net:uid-attributed`, port 443).
    - **Hand-off**: the package hosting the foreground UI (`foreground_host`)
      and services bound by the target in `dumpsys activity oom`
      (`oom_bound_by:<process>`) make delegates. Shared system delegates are
      never promoted to attributable candidates or gate packages; they are kept
      only with a TLS socket of their own.
  - **TLS-library confirmation** (root) — each attributable candidate's
    `/proc/<pid>/maps` adds `tls_lib:` evidence and may mark it `confirmed`.
    The zygote-preloaded Conscrypt `libssl.so` and tethering
    `libhttpengine.so` are mapped into every app process and count only as weak
    evidence (confirmed together with a TLS socket of that process).
  - **`discover --probe`** — a small Frida agent attached to the running app
    (launched if needed, thawed if frozen) records the binder interfaces it
    calls and its `connect()`s; packages behind known interfaces
    (`binder_descriptors.json`) become delegates with `handoff:binder:<descriptor>`
    evidence, unmapped interfaces are listed in the profile's
    `binder_descriptors` (escaped, capped).
  - **`discover --watch`** — follows process churn (restarts, new delegates)
    without Frida: one JSON line per event on stdout (schema
    `tlslibhunter.watch/1`: `event`, `pid`, `process`, `package`, `role`,
    `evidence`, `ts`) for `process_added`, `process_restarted`, `process_gone`
    and `evidence_added`, until Ctrl+C (exit 0) or `--duration` when given.
  - **Package-name validation** — package names are validated before they
    reach an `adb shell` command line.

## [0.3.2]

### Added
  - **Hint about related Android processes** — after attaching, tlsLibHunter
    looks up the target's other processes (same package or same app UID) and
    the package hosting the foreground UI. When another app hosts the UI it
    logs a WARNING naming those PIDs, e.g. for the Gemini app
    (`com.google.android.apps.bard`), whose launcher trampolines to the Google
    app: "Foreground UI of 'com.google.android.apps.bard' is hosted by
    'com.google.android.googlequicksearchbox' (PIDs 568 :search, 12274
    :googleapp, ...). TLS traffic is likely there". Other processes of the
    same app are reported at INFO.
  - **`--all-processes`** (Android) — scans the target and then every related
    process (UI host first, then sibling processes) through the regular
    single-process scan with the same options (`--unfreeze`, `-o`/extraction
    into per-PID directories, `-d`, ...). A process that cannot be scanned
    (attach timeout, isolated/permission-denied, exited) is logged and the
    remaining scans continue. Prints each process's table plus a combined
    summary table; `-f json` prints one combined document. For Gemini this
    finds the TLS libraries of the Google app processes that actually carry
    its traffic. On other platforms it warns and scans only the target.

## [0.3.1]

### Fixed
  - **Packaging warnings on install** — removed the deprecated
    `License :: OSI Approved :: MIT License` classifier (the SPDX `license="MIT"`
    field already declares it) and listed `tlslibhunter.scripts` explicitly as a
    package so the bundled Frida agents (`*.js`) are no longer flagged as
    "Package would be ignored".

## [0.3.0]

### Added
  - **`--unfreeze` retries an attach that timed out on a frozen process**
    (Android, root) — when the target is frozen by Android's cached-apps freezer
    (`cgroup.freeze=1`), tlsLibHunter unfreezes the process and retries the
    attach once. Android may re-freeze it later.
  - **App-aware targeting on mobile** — a target that matches no process name is
    resolved against installed apps by label or identifier (e.g. `Gemini` →
    `com.google.android.apps.bard`); a running app is attached with a WARNING
    naming it, and `-s` resolves an app label to its identifier before spawning.
    Ambiguous labels are refused.

### Changed
  - **Not-found errors say what to do next** — an app that is installed but not
    running is reported as such, with the `-s <identifier>` command to spawn it;
    otherwise the running apps are listed and `frida-ps -Uai` is suggested. This
    replaces the dump of the first 20 processes by PID (init, logd, vold, ...).
  - **With `-d`, expected backend errors print one line** — process/device not
    found and attach refused/timed out no longer print a traceback to the
    console; it goes only to the debug log file.

### Fixed
  - **Frida attach timeouts are reported as a Frida-level failure with a
    diagnosis** — "timed out while waiting for stop from process with PID n"
    (plain `frida` fails the same way) is now attributed to either the
    cached-apps freezer (e.g. Gemini on Android 14, whose launcher hands off to
    the Google app so the `bard` process is frozen in the background) or an
    existing tracer (`TracerPid` != 0, anti-debugging). Investigation showed
    Gemini is not using anti-debugging (`TracerPid` 0).

## [0.2.9]

### Fixed
  - **A named process that exists but cannot be instrumented is now reported
    instead of silently scanning a different one** — a permission failure on the
    exact match was treated as "not found", so `tlslibhunter Finder` fell through
    to a substring match, attached to `QLMarkdown Preview Extension (Finder)`
    (PID 16891) and titled the results `TLS Libraries in 'Finder'`.
  - **Results name the process actually instrumented**, through new
    `attached_process` / `attached_pid` / `target_mismatch` fields that every
    formatter renders and flags when it differs from what was requested.
  - **An ambiguous process name is refused rather than resolved arbitrarily**, and
    a fall-back to a looser name match is logged at WARNING with the candidates.
  - **A transport failure is no longer blamed on the target** — frida resolves a
    name over the device link before attaching, so a dead frida-server surfaced
    here and was reported as "likely hardened or SIP-protected".
  - **`--format json` is machine-parseable** — agent `console.log` output reached
    stdout through frida's default log handler, corrupting the JSON document, and
    is now routed to the logger on stderr.
  - **Extraction after crash recovery no longer fails silently** — a re-spawn
    replaced the scanner's session but the hunter kept the dead original, and
    because `extract()` short-circuits on an already-initialised hunter, every
    library failed against it.
  - **A spawned target is killed rather than left suspended indefinitely** when
    `attach` or `resume` fails after `device.spawn()`.
  - **A script is unloaded when `load()` raises or an extraction RPC fails**,
    instead of staying resident in the target for the rest of the run.
  - **`close()` releases the backend and device**, and a `--host` remote device is
    removed once the last backend using it closes.
  - **`python -m tlslibhunter` exits non-zero on failure** — `main()`'s return code
    was discarded, so a failed scan always exited 0 (the console script was fine).

### Changed
  - Process-name matching has a single definition (`is_exact_name` /
    `name_matches`) shared by the resolver and the frida backend, and both output
    formatters share one `attached_label()` helper.

### Testing
  - 63 new tests across three files covering target resolution, session ownership
    across crash recovery, and resource release on failure paths (365 total).
