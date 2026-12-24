---
'ePDS': patch
---

Container startup no longer recursively `chown`s the entire `/data` volume; it repairs ownership of the SQLite databases instead and rejects symlinked paths.

**Affects:** Operators

**Operators:** Startup now repairs ownership of the auth database at `DB_LOCATION` and the pds-core SQLite databases under `PDS_DATA_DIRECTORY` (`account.sqlite`, `sequencer.sqlite`, `did_cache.sqlite`) and their sidecars. Database directories must resolve canonically under `/data` with no symlinks or `.`/`..` segments; final-component symlinks are changed without following them.
