# Making a release

For maintainers. A release is the tag `v<version>` made by `scripts/build_dist.py release` on top of `main`; users get it through the marketplace (`.claude-plugin/marketplace.json` points at the tag). Two kinds of files are not in the tag and are downloaded and checked by SHA-256 on first use: the compiled module (`guard/native.json`, release `native-<version>`) and the ML models (`guard/ml/models.json`, releases `ml-models-*`).

## Order

1. **Version.** Set the version in `guard/.claude-plugin/plugin.json`, `.claude-plugin/marketplace.json` (`ref: v<version>`), the install docs and `guard/system_install.py`, and in `guard/native.json` (`version` and `release_url` ending in `/native-<version>/`). Commit on the release branch.
2. **Compiled module.** Push the release branch, then the tag `native-<version>` on its head:

   ```bash
   git push origin release/<version>
   git tag native-<version> && git push origin native-<version>
   ```

   The `native` workflow builds every system (Linux in the manylinux2014 image, glibc 2.17; all with Python 3.12), runs the tests on each build, and attaches the files, `SHA256SUMS` and `native-entries.json` to the release `native-<version>`.
3. **Fill `guard/native.json`.** Download `native-entries.json` from that release and copy its `files` block into `guard/native.json`. Check one file by hand:

   ```bash
   gh release download native-<version> -p native-entries.json -p 'aegis_native-*linux-x86_64*' -D /tmp/native-check
   sha256sum /tmp/native-check/aegis_native-*
   ```

   Commit and push. `build_dist.py release` refuses while any system has no SHA-256 or the version differs.

   After this tag, nothing in `native/` may change for this version: the guard's Python calls the module's functions, so the module and the code it ships with must come from the same source. A fix in `native/` means a new tag (`native-<version>` deleted and made again before anyone installed it, or the next version).
4. **ML models**, if changed: upload the model file to its `ml-models-*` release; `guard/ml/models.json` names the release, size and SHA-256.
5. **Merge** the release branch into `main` with a pull request (merge commit), after the tests workflow passes.
6. **Tag.** On an up-to-date `main` (a checkout without `packaging/public`):

   ```bash
   python3 scripts/build_dist.py release
   git push origin v<version>
   gh release create v<version> --verify-tag --notes-file <notes>
   ```

   `build_dist.py release` runs the tests, then commits `guard/` as built (without any compiled module) on top of `main` and tags that commit. It does not tag `main` itself.

## Without the workflow

If the workflow cannot run, build on each system with `python3.12 scripts/build_native.py` (Linux: inside `quay.io/pypa/manylinux2014_<arch>` with `/opt/python/cp312-cp312/bin/python`, then `objdump -T guard/aegis_native.abi3.so | grep -o 'GLIBC_[0-9.]*' | sort -V | tail -1` must print `GLIBC_2.17` or lower), rename each file as `guard/native.json` names it, upload them with `gh release upload native-<version> <files>`, and fill in each `size` and `sha256` from `sha256sum` and `stat -c %s`.
