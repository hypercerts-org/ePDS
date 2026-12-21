---
'ePDS': patch
---

- Container startup no longer recursively `chown`s the entire `/data` volume; it repairs ownership of the SQLite database configured by `DB_LOCATION` and its sidecar files instead.
