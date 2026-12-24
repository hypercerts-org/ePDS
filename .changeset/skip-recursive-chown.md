---
'ePDS': patch
---

Container startup no longer recursively `chown`s the entire `/data` volume; it repairs ownership of the SQLite databases instead and rejects symlinked paths.

**Affects:** Operators

**Operators:** Startup now repairs ownership of the auth database at `DB_LOCATION` and the pds-core SQLite databases under `PDS_DATA_DIRECTORY` (`account.sqlite`, `sequencer.sqlite`, `did_cache.sqlite`) and their sidecars. It refuses to repair through a symlinked parent directory and changes symlinks at the final component without following them.
