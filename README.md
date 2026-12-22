# obox App Search (`app-search.community`)

Search-box-only native Rust extension for **obox** that discovers locally installed applications across Windows, macOS, and Linux, extracts real native application icons on demand, and displays each app's icon, name, and path directly in the obox search box & quick launcher.

## Features
- **Search-Box Only**: Registers solely via `contributes.searchProviders` (no extra micro-app tile clutter).
- **Real Native App Icons**: Extracts native icons via Win32 Shell/GDI FFI on Windows, `.icns` via `sips` on macOS, and FreeDesktop icon theme lookup on Linux.
- **Instant Sub-Millisecond Search**: Supports exact, prefix, word-initial/acronym, substring, and fuzzy subsequence matching.
- **Ultra-Low Memory Footprint**: Lazily extracts and caches icons only for matched apps (bounded cache).
