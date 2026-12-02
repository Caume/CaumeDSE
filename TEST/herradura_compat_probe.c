#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include "herradura_compat.h"
#include "herradura_storage_vectors.h"

#ifdef CDSE_PROBE_LEGACY_DUPLEX
#define CDSE_PROBE_ENCRYPT hske_nl_v2_duplex_encrypt
#define CDSE_PROBE_DECRYPT hske_nl_v2_duplex_decrypt
#define CDSE_PROBE_CIPHERTEXT expectedDuplexCiphertext97
#define CDSE_PROBE_TAG expectedDuplexTag97
#define CDSE_PROBE_EMPTY_TAG expectedDuplexTag0
#else
#define CDSE_PROBE_ENCRYPT hske_nl_aead_encrypt
#define CDSE_PROBE_DECRYPT hske_nl_aead_decrypt
#define CDSE_PROBE_CIPHERTEXT expectedNLA1Ciphertext97
#define CDSE_PROBE_TAG expectedNLA1Tag97
#define CDSE_PROBE_EMPTY_TAG expectedNLA1Tag0
#endif

int main(void)
{
    BitArray key=BA_INIT;
    BitArray nonce=BA_INIT;
    uint8_t plaintext[97], ciphertext[97], decrypted[97], tag[32];
    const uint8_t aad[]="cdse-independent-hkx-test-aad-v1";
    size_t i;
    for (i=0;i<32;i++)
    {
        key.b[i]=(uint8_t)(0x10+i*3);
        nonce.b[i]=(uint8_t)(0xa0-i*5);
    }
    for (i=0;i<sizeof(plaintext);i++) plaintext[i]=(uint8_t)((i*7+3)&0xff);
    CDSE_PROBE_ENCRYPT(&key,&nonce,aad,sizeof(aad)-1,plaintext,sizeof(plaintext),ciphertext,tag);
    if (memcmp(ciphertext,CDSE_PROBE_CIPHERTEXT,sizeof(ciphertext)) ||
        memcmp(tag,CDSE_PROBE_TAG,sizeof(tag)) ||
        !CDSE_PROBE_DECRYPT(&key,&nonce,aad,sizeof(aad)-1,CDSE_PROBE_CIPHERTEXT,sizeof(ciphertext),CDSE_PROBE_TAG,decrypted) ||
        memcmp(plaintext,decrypted,sizeof(plaintext))) return 1;
    CDSE_PROBE_ENCRYPT(&key,&nonce,aad,sizeof(aad)-1,plaintext,0,ciphertext,tag);
    if (memcmp(tag,CDSE_PROBE_EMPTY_TAG,sizeof(tag))) return 1;
    return !CDSE_PROBE_DECRYPT(&key,&nonce,aad,sizeof(aad)-1,plaintext,0,CDSE_PROBE_EMPTY_TAG,decrypted);
}
