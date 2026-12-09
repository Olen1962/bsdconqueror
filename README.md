# BSDConqueror

A native process memory scanner and editor for **FreeBSD**, written in Rust (`egui`/`eframe`).
It relies exclusively on **native base system tools** (`ps`, `procstat`, and `ptrace(2)`) —
no external dependencies such as `scanmem` are required.

> Inspired by GameConqueror/scanmem, written from scratch for FreeBSD. Use only on
> programs you own (e.g., single-player games).

## Highlights

- **Process filtering & sorting** by PID, user, and command.
- **Exact-value byte-by-byte scanning** for 1, 2, 4, and 8-byte integers, `float`, and `double`
  (finds unaligned values in emulators such as DOSBox).
- **Unknown-value scanning** (snapshot + `Increased`, `Decreased`, `Changed`, `Unchanged`, `Equal to`).
- **Search undo** (up to 5 steps), **real-time updates**, and **value locking** on selected rows.
- **13-language UI** with embedded `.po` translations, light/dark/system themes, and interface zoom.

## Requirements

- **FreeBSD** (tested on 14.x) with `ps` and `procstat` (base system).
- **X11 or Wayland** graphical environment.
- **Rust 1.85+** and `cargo`.

## Permissions

- **Same-user processes:** root is not required if `security.bsd.unprivileged_proc_debug=1`
  (FreeBSD default).
- **Other users' processes** (or if the sysctl is `0`): run as `root`.

If you see `PT_ATTACH failed ... Operation not permitted`, check these permissions.

## Build and Install

Always build in release mode (`--release` / `make`); byte-by-byte scanning is much slower in debug builds.

```sh
git clone git@github.com:Olen1962/bsdconqueror.git
cd bsdconqueror
make
./target/release/bsdconqueror
```

To install the binary and desktop integration (compatible with FreeBSD `bmake` and GNU `make`):

```sh
make install            # installs under /usr/local by default
make PREFIX=/usr install
make DESTDIR=/tmp/pkg PREFIX=/usr/local install
make uninstall
```

## Documentation

- [User Guide (Doc/USAGE.md)](Doc/USAGE.md) — workflow, shortcuts, preferences, `ptrace` safety notes, and known limitations.
- [Changelog & Roadmap (CHANGELOG.md)](CHANGELOG.md) — release history and planned work.
- [Developer Notes (AGENTS.md)](AGENTS.md) — architecture, scanner conventions, build/test commands, and translation workflow.

## License

Original code, icons, and documentation are dedicated to the **public domain** ([Unlicense](LICENSE)),
provided "as is" without warranty or attribution requirements. Third-party Rust crates fetched
via `cargo` (such as `egui`/`eframe`) retain their own respective licenses.
