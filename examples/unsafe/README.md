# Unsafe on purpose

This folder proves that the gate works: `driftguard scan examples/unsafe` must exit with code 1.

It contains no secret, not even a fake one, because a fake key in a repository can block the
upload to GitHub. The test for secrets (`tools/leak_demo.py`) creates a random key in a
temporary folder, scans it, and deletes it.
