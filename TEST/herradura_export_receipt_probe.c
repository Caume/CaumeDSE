#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <openssl/sha.h>
#include <herradura.h>

/* Standalone draft receipt vectors generated with the pinned Python suite. */
enum { cmeReceiptBodyBytes=132, cmeReceiptTagBytes=32, cmeReceiptBytes=164 };

static const struct
{
    uint64_t generation;
    uint8_t exportId;
    uint8_t keyId;
    size_t sealedLength;
    const char *tag;
    const char *digest;
} cmeReceiptVectors[]={
    {1, 3, 4, 1,
     "f2453b84e0d3e6c620c04e8906a8c4ed5195c8924f74eb7dc31da15b08c78b3c",
     "3f47e3f741c420d82d2ac6cb66104487488d9fb8b47629ca8fb49b6f88f10281"},
    {256, 5, 6, 768,
     "084c5acf59a5f66319688258c216dbf119595355d1839cb7c2f292bff5c7e005",
     "2f05272e19a8dcb1528e207b5270429f888b5f9022108b06c192db316af89113"}
};

static void cmeReceiptStoreU64(uint8_t output[8], uint64_t value)
{
    for (size_t i=0;i<8;i++) output[i]=(uint8_t)(value>>(56-8*i));
}

static int cmeReceiptMatchesHex(const uint8_t bytes[32], const char expected[65])
{
    static const char hex[]="0123456789abcdef";
    for (size_t i=0;i<32;i++)
        if (expected[2*i]!=hex[bytes[i]>>4] || expected[2*i+1]!=hex[bytes[i]&15]) return(0);
    return(1);
}

int main(void)
{
    for (size_t i=0;i<sizeof cmeReceiptVectors/sizeof cmeReceiptVectors[0];i++)
    {
        uint8_t receipt[cmeReceiptBytes]="CDSE-HKX-EXPORT";
        uint8_t key[cmeReceiptTagBytes], sealed[768], receiptDigest[SHA256_DIGEST_LENGTH];

        receipt[17]=1;
        receipt[19]=1;
        memset(receipt+20,1,16);
        memset(receipt+36,2,16);
        memset(receipt+52,cmeReceiptVectors[i].exportId,16);
        memset(receipt+68,cmeReceiptVectors[i].keyId,16);
        cmeReceiptStoreU64(receipt+84,cmeReceiptVectors[i].generation);
        cmeReceiptStoreU64(receipt+92,cmeReceiptVectors[i].sealedLength);
        for (size_t j=0;j<sizeof key;j++) key[j]=(uint8_t)(i==0 ? j : 255-j);
        for (size_t j=0;j<sizeof sealed;j++) sealed[j]=(uint8_t)j;
        if (i==0) sealed[0]='x';

        if (!SHA256(sealed,cmeReceiptVectors[i].sealedLength,receipt+100)) return(1);
        hmac_hfscx_256(key,receipt,cmeReceiptBodyBytes,receipt+cmeReceiptBodyBytes);
        if (!SHA256(receipt,sizeof receipt,receiptDigest) ||
            !cmeReceiptMatchesHex(receipt+cmeReceiptBodyBytes,cmeReceiptVectors[i].tag) ||
            !cmeReceiptMatchesHex(receiptDigest,cmeReceiptVectors[i].digest))
        {
            fprintf(stderr,"Draft export receipt vector %zu differs from the Python reference.\n",i+1);
            return(1);
        }
    }
    puts("Both draft export receipt vectors match.");
    return(0);
}
