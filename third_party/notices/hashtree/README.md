# hashtree notices

`github.com/pk910/hashtree-bindings` ships a prebuilt `lib/<os_arch>/libhashtree.a`
and names the commit it was built from in `lib/HASHTREE_VERSION`. The module's
`LICENSE` covers the Go bindings only. This folder holds the notices of the
native library for the commit in `HASHTREE_VERSION` here.
`scripts/bundle-licenses.py` adds them when the module's `lib/HASHTREE_VERSION`
names the same commit, and fails otherwise. The script holds the sha256 of each
notice file below and fails if a file differs from it.

| File | Source |
| --- | --- |
| `LICENSE` | `LICENSE` of https://github.com/OffchainLabs/hashtree at that commit, unchanged (MIT). |
| `NOTICE.source-headers` | The leading comment of each source file that `src/Makefile` builds into the library, unchanged, one copy per distinct text. Copyright holders and years differ between files, and the x86 files name Intel's code as their origin. |
| `LICENSE.intel-ipsec-mb` | `LICENSE` of https://github.com/intel/intel-ipsec-mb at commit `88400261c1c5c614bc4aa5eb59c7a6b54ed6c869`, unchanged (BSD 3-Clause, "Copyright (c) 2012-2023, Intel Corporation"). The hashtree headers that cite Intel name the years 2012-2023, except `src/sha256_sse_x1.S`, which names 2012-2021. hashtree does not ship this text. |

hashtree at that commit has no other licence, notice, copying or patents file.

## Updating

When hashtree-bindings moves to a new hashtree commit, fetch the files again
and review them before changing `HASHTREE_VERSION`:

```sh
gh api "repos/OffchainLabs/hashtree/git/trees/<commit>?recursive=1" --jq '.tree[].path'
gh api "repos/OffchainLabs/hashtree/contents/LICENSE?ref=<commit>" \
  -H "Accept: application/vnd.github.raw" > LICENSE
```

Read the tree for new notice files and vendored code, and the header of every
file in `OBJ_LIST` of `src/Makefile` for new copyright or origin lines. Then
put the sha256 of each changed notice file (`sha256sum LICENSE* NOTICE*`) into
`HASHTREE_NOTICE_FILES` of `scripts/bundle-licenses.py`.
