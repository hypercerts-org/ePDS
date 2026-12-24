---
'ePDS': patch
---

Container startup no longer recursively `chown`s the entire `/data` volume; it repairs ownership of the SQLite databases instead without following symlinks.

**Affects:** Operators

**Operators:** Startup now repairs ownership of the auth database at `DB_LOCATION` and the pds-core SQLite databases under `PDS_DATA_DIRECTORY` (`account.sqlite`, `sequencer.sqlite`, `did_cache.sqlite`) and their sidecars. Symlinks are not followed.
