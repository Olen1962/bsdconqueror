# BSDConqueror User Guide

## Workflow

BSDConqueror helps you find where a program stores a value in memory (lives,
coins, score, etc.) and change or freeze it.

1. Select the target process from the process list.
2. Enter a value (or choose **Unknown value** for a snapshot) and run **First Search**.
3. Change the value in the target program and use **Next Search** to narrow down the candidates.
4. Double-click or use **Add Selected** to move the final addresses to the bottom list to edit or lock them.

> [!NOTE]
> Use BSDConqueror only with programs you own (for example, single-player games).
> Do not use it on online games or other people's software.

## Search Modes and Features

- **Process list:** Filter by name, PID, or user, and sort columns.
- **Data types:** Supports **1, 2, 4, and 8-byte integers**, **float** (4 bytes), and
  **double** (8 bytes). The default mode is `"2 and 4 Bytes"`, and `"Auto"` searches
  integers along with float and double (decimal inputs like `1.5` skip integer widths;
  `100.0` counts as an integer). Float and double comparisons apply epsilon tolerance
  to mitigate rounding inaccuracies in emulators and games (such as DOSBox).
- **Unknown value search:** The first scan takes a memory snapshot of a single selected
  type (aligned to that type's size). Subsequent scans filter by **Increased**,
  **Decreased**, **Changed**, **Unchanged**, or **Equal to**.
- **Byte-by-byte exact scanning:** In exact-value mode, all readable/writable regions
  are scanned byte by byte so unaligned values (common in DOS games running inside
  emulators) can still be found. Subsequent scans read contiguous 4 KB page windows
  in batches for speed.
- **Found list:** Shows up to 20 distinct addresses. When the same address matches at
  multiple widths, only the narrowest width is shown.
- **Undo:** Restores up to 5 previous candidate lists.
- **Bottom list & Locks:**
  - Edit values (double-click or `F2`) and descriptions (double-click).
  - When multiple rows are selected, value edits and locks apply to **all selected rows**.
  - **Lock** (padlock) continuously writes the value every 0.3 s to keep it fixed.
  - Real-time value refresh runs every 1 s (or 0.3 s while locks are active).
- **Multi-language UI:** Supports 13 languages (English, Spanish, German, French,
  Italian, Polish, Portuguese, Ukrainian, Russian, Brazilian Portuguese, Catalan,
  Dutch, and Swedish) via embedded `.po` translation files.

## How It Works and Safety Implications

BSDConqueror attaches to the target process using `ptrace` (`PT_ATTACH`), reads or
writes memory with `PT_IO`, and detaches immediately afterward.

- **Target process pauses:** While attached, the target process is paused. The first
  scan can take several seconds during which the target program remains frozen.
- **Active locks:** Cause a very brief pause every 0.3 s to rewrite locked values.
- **Data corruption risk:** Changing a program's memory can crash it or corrupt saves.
  Back up your save files beforehand.
- **Width caution:** Writing 4 bytes to a value that only occupies 2 bytes will also
  overwrite the following 2 bytes, which may belong to another variable. When in doubt,
  use **2 bytes**.

## Keyboard & Mouse Shortcuts

| Action | Shortcut |
|---|---|
| Search | `Enter` in the Value box |
| Edit row value | Double-click Value, or `F2` |
| Edit description | Double-click Description |
| Select all (bottom list) | `Ctrl+A` |
| Remove selected rows | `Delete` |
| Deselect | `Esc` |
| Zoom | `Ctrl` + mouse wheel (`Ctrl +`, `Ctrl -`, `Ctrl 0`) |

## Preferences

Preferences (zoom, window size, column and panel widths, search type, language, and
theme) are saved in `~/.config/bsdconqueror/config.ini` (or under
`$XDG_CONFIG_HOME/bsdconqueror/`). It is a plain text INI file; delete it to restore
all defaults.

## Known Limitations

- 1-byte values between 128 and 255 are displayed as signed negative numbers.
- Exact-value searches are limited to 16 million candidate addresses. Unknown-value
  searches are limited to 8 million candidates (and undo snapshots to 1 million)
  because each candidate also stores its previous value.
- Only readable and writable memory regions are scanned (no device mappings or guard pages).
- **No pointer scan support:** BSDConqueror does not resolve multi-level pointer
  chains. For its primary FreeBSD target audience — emulators such as **DOSBox**,
  ScummVM, and retro games — this is generally unnecessary because emulated memory
  lives in contiguous, static blocks without ASLR or complex dynamic object graphs.
