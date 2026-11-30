# sha3-d

This is a SHA-3 library written entirely in D. It implements the Keccak
hashing algorithm and it is fully compatible with the Phobos Digest API (std.digest).

Introduced in 2015, SHA-3 is the latest member of the SHA family. SHA-3 is
already used in production-ready projects worlwide, including SQLite3 for both
internal and download integrity operations. For more information about SHA-3,
consult [NIST FIPS PUB 202](http://dx.doi.org/10.6028/NIST.FIPS.202) (PDF).

This module implements the six official hashing algorithms:
SHA3-224, SHA3-256, SHA3-384, SHA3-512, SHAKE-128, and SHAKE-256.

    ⚠️  Not yet audited by a cryptography expert.
    
    Tests are performed against output of other reputable tools.

Features:
- A much faster alternative to keccak-tiny.
- Implementation tested with DMD, GDC, and LDC compilers.
  - Also tested with GDC on AArch64 and s390x (big-endian) under QEMU.
- Hashing several messages at once with SIMD (`__vector`).
- Compatible with HMAC templates (`std.digest.hmac`).
- Creating your own XOFs (e.g., SHAKE-256/1024).
- Tested against [buffer overflows and infinite loops](https://mouha.be/sha-3-buffer-overflow/).
  - The unittest is disabled by default since it allocates 4294967296 Bytes (4 GiB) of memory.
  - The unittest is available as configuration "test-overflow".

Pull Requests accepted.

**Security issue? Consult [SECURITY.md](../master/.github/SECURITY.md).**

# Usage

To include it in your project, simply import the `sha3d` package.

## Digest API

If you are unfamiliar with the Digest API, here is a quick summary.

There are two APIs available: Template API and OOP API.

### Template API

The template API uses a structure template and is a good choice if your
application only plans to support one digest algorithm.

```d
SHA3_256 sha3_256;
sha3_256.put("abc");
assert(sha3_256.finish() == cast(ubyte[])
    hexString!"3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532");

sha3_256.start(); // Reset
sha3_256.put("abcdef");
assert(sha3_256.finish() == cast(ubyte[])
    hexString!"a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a");
```

### OOP API

The OOP API uses a class (object) implementation and is a good choice if
your application plans to support one or more digest algorithms.

```d
Digest sha3_256 = new SHA3_256Digest();
sha3_256.put("abc");
assert(sha3_256.finish() == cast(ubyte[])
    hexString!"3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532");

sha3_256.start(); // Reset
sha3_256.put("abcdef");
assert(sha3_256.finish() == cast(ubyte[])
    hexString!"a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a");
```

There are numerous ways to avoid GC allocation. For example, when using a digest
in a function scope, you can perform a scoped allocation (`scope dgst = new ...`).

## Multi-message API (SIMD)

`KECCAKx` hashes several equal-length messages at once using `__vector`,
one Keccak state per vector lane. Useful for tree hashing or many fixed-size
chunks. Any `KECCAK` type gives its multi-message variant with `.x!lanes`
(e.g., `SHAKE256.x!2`). Use `isKECCAKxSupported!(lanes)` to check the lane
count at compile time. DMD supports 2 lanes (128-bit), GDC up to what the
target enables (e.g., 4 lanes with `-mavx2`), and LDC any count.

```d
SHA3_256.x!2 sha3_256x2;
sha3_256x2.put(cast(const(ubyte)[])"abc", cast(const(ubyte)[])"xyz");
ubyte[32][2] digests = sha3_256x2.finish();
assert(digests[0] == sha3_256Of("abc"));
assert(digests[1] == sha3_256Of("xyz"));
```

# License

Published under the Boost License 1.0.