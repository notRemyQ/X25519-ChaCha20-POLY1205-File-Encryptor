#ifndef CURVE25519_DONNA_H
#define CURVE25519_DONNA_H

#include <string.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef uint8_t u8;
typedef int32_t s32;
typedef int64_t limb;

int curve25519_donna(u8* mypublic, const u8* secret, const u8* basepoint);

#ifdef __cplusplus
}
#endif

#endif /* CURVE25519_DONNA_H */