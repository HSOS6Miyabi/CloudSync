# Independent OpenList Chunk → CloudSync Local import fixture (not yet run)

The producer is an ordinary Go test placed only in a separate clean
OpenList source archive/worktree at
`812488e2b1ed4da28d1affdbb68ffd1754c59167`. It invokes the actual
`drivers/chunk.Chunk` Put/List/Get/Link, not a reimplemented writer.
The Local backing driver and DB are isolated to the fresh synthetic fixture;
there is no OpenList server, credentials, HTTP, provider endpoint or real storage.

Exact inspected OpenList blobs:
- `drivers/chunk/driver.go` 1ebc8aef6c58fffaf98c6a2090b6b1c5517d6b24
- `drivers/chunk/meta.go` 43e24c8969b4eaaca4d5db2ebc66f041611c01c7
- `drivers/chunk/obj.go` 1885a925751e1cc3d670dfe3b2f8882d3a42e38a
- `drivers/local/driver.go` 12caf8ae718b57b3ac40f5bb3d57c61f04e480ff
- `drivers/local/meta.go` f4536bd2f75eb2399d8ea15e15e15d3099cf88a9

The OpenList default `chunk_large_file_only` is false, unlike the CS
`OpenListFormat::default` true; the fixture explicitly sets true in both
implementations. Part index is decimal zero-based (unlike rclone one-based
fixed-width flat names). OpenList uses a prefixed directory rather than a
rclone metadata file; hash markers are 1 byte zero, names carry hash values.
Exact-size multiples have no extra zero tail. No authoritative total/count
manifest exists in OpenList's group. Its Get/List can infer only observed
tail and ignore unknown names; this is not sufficient integrity evidence.
The independent expected length and BLAKE3 are mandatory for CS import.
The source producer writes 131089 deterministic bytes in three parts plus
three hash markers, with explicit custom suffix .jpg.

Future qualified runner sequence (no action authorized by this note):
1. Verify exact OpenList closure and pinned offline Go toolchain/dependencies.
   Fresh direct private ordinary Windows local NTFS root named olc-<16 hex>,
   held identities/ACL allowed writers and same-source ancestry pre/post.
   Existing root must be empty. No production checkout mutation; copy only
   cs_foreign_chunk_fixture_test.go into isolated drivers/chunk.
2. With truly sterile child-only environment, explicit
   CS_OWN_OPENLIST_CHUNK_ROOT and CS_OWN_OPENLIST_CHUNK_PRODUCER=
   EXACT_OPENLIST_CHUNK_LOCAL_FOREIGN_V1; offline no toolchain auto-fetch.
   Run only TestCSForeignActualChunkProducerLocalOnly. Keep actual natural
   process terminal, raw stdout/stderr, exact binary/source/tool receipts.
   Require unique actual producer marker, actual six physical members with
   exact identities, sizes and full SHA256 before any Rust consumer.
3. On known natural0 and exact producer output, run only the prequalified
   immutable Rust lib test
   large_file_chunk_local::tests::local_import_actual_openlist_chunk_driver_foreign_group
   --ignored --exact --nocapture --test-threads=1, explicit same root and
   CS_OWN_OPENLIST_CHUNK_CONSUMER=EXACT_OPENLIST_CHUNK_LOCAL_FOREIGN_V1.
   The consumer independently regenerates expected BLAKE3, holds original
   group identities and uses CS import_verified; exact private sink readback.
   Verify six source physical identities and SHA256 again after natural0.
   No replay, no partial receipt as PASS, retain own fixture on uncertainty.

Scope: actual local-only raw OpenList Chunk → CS import interoperability if
both stages pass. No upload to an OpenList instance, real provider proof,
CS OpenList publisher, compression/crypt interoperability, automatic route,
or catalog mutation. Existing manual rclone acceptance is not repeated.