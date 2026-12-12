# AGENTS.md - lmssl

lmssl is the OpenSSL 4.0.3 command line as one static executable, plus a way to script libcrypto/libssl with compiled lmscript `_lmcode_` bytecode (C/C++, CMake).

## Relationships

```repo-map
repo: lmctl-ai/lmssl
depends_on: lmctl-ai/lmcode-cpp   # sdk.lock pin
dependents: lmctlhq/interpreters   # pinned netcrypt runtime built from lmssl
```

## Start here

Read `durable-memory/index.md` first (design notes, read in numeric order). Then `README.md`.

## Build and test

```sh
cmake -S . -B build && cmake --build build --parallel 4
./test.sh        # builds and runs every check; LMSSL_NETWORK=1 enables the public-site example
```

Needs cmake, a C/C++ toolchain, perl, make, and lmscript (`@lmctl-ai/lmctl`).

## Rules for agents

- The pins `openssl.lock` and `sdk.lock` define the OpenSSL and lmcode versions; change them deliberately and update `durable-memory/`.
- Keep `durable-memory/` current when behavior changes; Markdown only, no secrets, no transcripts.
- Never commit keys, credentials or build output. Do not edit CI unless asked.
