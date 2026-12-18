# mldsa-native (vendored)

- Upstream: https://github.com/pq-code-package/mldsa-native
- Tag: **v2.1.0**, commit `c9999d77599a9f0f0281ad745ad59a83f177b22c`
- Licence: Apache-2.0 OR ISC OR MIT (`LICENSE`, copied from upstream)
- Copied: the upstream `mldsa/` directory only (single-CU `mldsa_native.c`, public header `mldsa_native.h`,
  upstream default `mldsa_native_config.h`, `src/`). Removed: `src/native/`, `src/fips202/native/`
  and `mldsa_native_asm.S` (aarch64/x86_64 backends, never compiled for Xtensa).
- No upstream file is edited. Project settings live in `port/siot_mldsa_config.h`, selected by
  `MLD_CONFIG_FILE` in `CMakeLists.txt`.

Re-vendor / verify:
```bash
git clone --depth 1 --branch v2.1.0 https://github.com/pq-code-package/mldsa-native /tmp/mldsa-native
diff -r /tmp/mldsa-native/mldsa mldsa | grep -v "Only in /tmp"    # expect no output
```

Settings: `MLD_CONFIG_PARAMETER_SET=44`, `MLD_CONFIG_REDUCE_RAM`, verify-only
(`NO_KEYPAIR_API`, `NO_SIGN_API`, `NO_RANDOMIZED_API`, so no RNG needed), namespace `siot_mldsa44_*`,
internal API `static`, zeroize → `mbedtls_platform_zeroize()`, compiled at `-O2`.
