#ifndef MANAGER_SIGN_H
#define MANAGER_SIGN_H

/*
 * Manager signing certificates are identified by the SHA-256 of the DER
 * certificate only. Certificate size is deliberately not pinned: it adds no
 * trust (the digest already commits to the exact bytes) and would have to be
 * refreshed whenever a manager changes its signing certificate.
 *
 * Add a manager by appending one X(name, sha256) row. It is picked up by
 * kernel/manager/apk_sign.c automatically.
 */
#define KSU_MANAGER_SIG_LIST(X)                                                                      \
    X("KernelSU", "c371061b19d8c7d7d6133c6a9bafe198fa944e50c1b31c9d8daa8d7f1fc2d2d6")               \
    X("KernelSU-Next", "79e590113c4c4c0c222978e413a5faa801666957b1212a328e46c00c69821bf7")          \
    X("SukiSU-Nova", "947ae944f3de4ed4c21a7e4f7953ecf351bfa2b36239da37a34111ad29993eef")           \
    X("FinaSU", "2d89b50aaf1db013c2b6738f973f48b62ea21a3a8d7216bfec3521065d448458")                \
    X("KazeSU", "d91ed440459ff575f9bbdb0b294f8d679b1591a37538aafcf1d0073da5dbe968")                \
    X("KowSU", "484fcba6e6c43b1fb09700633bf2fb4758f13cb0b2f4457b80d075084b26c588")                    \
    X("MidoriSU", "b9ee6759de4794f954883458b722b97ae6527cb7709a051db9a2348c0eea1e42")                \
    X("RexxSU", "4359c171f32543394cbc23ef908c4bb94cad7c8087002ba164c8230948c21549")

// Baka-SU/BakaSU
#define EXPECTED_HASH_BAKASU "d3469712b6214462764a1d8d3e5cbe1d6819a0b629791b9f4101867821f1df64"

typedef struct {
    unsigned size; // 0 = match any certificate size (hash-only matching)
    const char *sha256;
    const char *name;
} apk_sign_key_t;

#endif /* MANAGER_SIGN_H */
