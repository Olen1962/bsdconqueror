# Changelog

## 0.30.0

- Added float (4-byte) and double (8-byte) scanning with epsilon tolerance.
- Added unknown-value scanning (`Increased`, `Decreased`, `Changed`, `Unchanged`, `Equal to`).
- Added search undo history (up to 5 previous result sets).
- Optimized subsequent scans using 4 KB page-window batch reads.
- Added embedded `.po` localization support for 13 languages (`en`, `es`, `de`, `fr`, `it`, `pl`, `pt`, `uk`, `ru`, `pt-BR`, `ca`, `nl`, `sv`).
- Added FreeBSD desktop integration (`bsdconqueror.desktop`, icons, and `Makefile` install targets).

## 0.20.0

- Native FreeBSD scanner using `ps`, `procstat`, and `ptrace(2)` (`PT_ATTACH`/`PT_IO`) without external `scanmem` dependency.

---

## Roadmap

- Unsigned integer support (e.g. display `0..255` for 1-byte values).
- Integration tests with a real target process (`ptrace` is not exercised in unit tests).
