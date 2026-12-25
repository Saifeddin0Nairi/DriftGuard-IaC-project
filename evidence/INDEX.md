# Evidence index

Every row is a real run on the author's computer. `tools/evidence.py` ran the command and saved the
output and the exit code in the log file.

- **Terminal images are rendered from the saved output** (the log of the same row), because the screen
  was locked during the night. They are not photos of a desktop window.
- Rows whose command starts with `browser` are real screenshots of a web page in headless Chromium.
- Tokens, keys and the Windows user name are replaced by `<hidden>` and `<user>`. Nothing else is changed.
- An exit code other than 0 can be the wanted result: a gate that blocks unsafe code must fail.

Check the files: `python tools/evidence.py verify`

| No | Phase | What it proves | Command | Exit code | Image | Log | SHA-256 of the image | SHA-256 of the log |
|---|---|---|---|---|---|---|---|---|
| 01 | 0 | Every tool is installed in its pinned version and its checksum is verified | `python tools/bootstrap.py --check` | 0 | [01_versions.png](01_versions.png) | [01_versions.log](01_versions.log) | `1437490d468d6c4d7ef679a7fd30457b813400362073e5e988651662a0107e7b` | `56543413f6720386041650114faa543455a10349a63597553ea7844d25a7c826` |
| 03 | 1 | Safe code passes the gate (exit code 0) | `driftguard scan` | 0 | [03_scan_safe.png](03_scan_safe.png) | [03_scan_safe.log](03_scan_safe.log) | `74a5958aff7f05700546b27bd61c685d47b75b0f9b7196e081fafaf87330b20e` | `28649dadae6dddcc270b16f51ca07815f4298b0ba0da37b8f2fe1989dfa81cbb` |
| 04 | 1 | Unsafe code is blocked, with a reason for each problem (exit code 1) | `driftguard scan examples/unsafe` | 1 | [04_scan_unsafe.png](04_scan_unsafe.png) | [04_scan_unsafe.log](04_scan_unsafe.log) | `0041b4c58c3875203783c755e02ac0b72532a6c083dee2d9698c879881bf9a0a` | `9ad00a8d2d65f058dfa228790ed11e2a330a7967bd81dfc1558c2fd97acb76c7` |
| 05 | 1 | A leaked key is blocked, and the key is never stored in the repository | `python tools/leak_demo.py` | 1 | [05_scan_secret.png](05_scan_secret.png) | [05_scan_secret.log](05_scan_secret.log) | `44b1ec92aadf4f69fcdc14d17c4aab3b2bd36de623fd6fe733f2a30a7f899729` | `fd7bcc2a1fdfe79cdda16fd7684036e9ea3a43134197118575794ef6152cbfd5` |
| 06 | 1 | The hardening playbook is lint-clean, works on a new server, and is idempotent | `python tools/ansible_test.py` | 0 | [06_ansible_run.png](06_ansible_run.png) | [06_ansible_run.log](06_ansible_run.log) | `8254959d056dcbf820b7a5454b73cf7bfe956fd8330a658a30c2fdaa89c815bc` | `73864726c6eb812f39a29db2e654afb7376c09755784a06706007a16a2dc0f7d` |
