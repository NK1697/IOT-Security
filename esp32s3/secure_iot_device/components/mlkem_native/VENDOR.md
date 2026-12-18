# mlkem-native (vendored)

- Upstream: https://github.com/pq-code-package/mlkem-native
- Tag: **v2.1.0**, commit `4d69d6b0358e678e3a694ea1bb8404a41770f68e`
- Licence: Apache-2.0 OR ISC OR MIT (`LICENSE`, copied from upstream)
- Copied: the upstream `mlkem/` directory only (single-CU `mlkem_native.c`, public header `mlkem_native.h`,
  upstream default `mlkem_native_config.h`, `src/`). Removed: `src/native/`, `src/fips202/native/`
  and `mlkem_native_asm.S` (aarch64/x86_64 backends, never compiled for Xtensa).
- No upstream file is edited. Project settings live in `port/siot_mlkem_config.h`, selected by
  `MLK_CONFIG_FILE` in `CMakeLists.txt`.

Re-vendor / verify:
```bash
git clone --depth 1 --branch v2.1.0 https://github.com/pq-code-package/mlkem-native /tmp/mlkem-native
diff -r /tmp/mlkem-native/mlkem mlkem | grep -v "Only in /tmp"    # expect no output
```

Settings: `MLK_CONFIG_PARAMETER_SET=512`, namespace `siot_mlkem512_*`, internal API `static`,
randombytes → `esp_fill_random()`, zeroize → `mbedtls_platform_zeroize()`, compiled at `-O2`.
