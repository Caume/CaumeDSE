#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <openssl/evp.h>
#include <herradura.h>

/* Standalone evaluation against a modern header. The storage build has its own probe. */
enum { cmeProbeMaxBytes=4097, cmeProbeTagBytes=32, cmeProbeSentinel=0x5a };
static const uint8_t cmeProbeAAD[]="cdse-modern-aead\0storage";
_Static_assert(KEYBITS==256 && KEYBYTES==32,"probe requires a 256-bit provider");

typedef int (*cmeProbeOpen)(const BitArray *, const BitArray *, const uint8_t *, size_t,
    const uint8_t *, size_t, const uint8_t *, uint8_t *);

typedef struct
{
    const char *name;
    void (*seal)(const BitArray *, const BitArray *, const uint8_t *, size_t,
        const uint8_t *, size_t, uint8_t *, uint8_t *);
    cmeProbeOpen open;
} cmeProbeAlgorithm;

static const cmeProbeAlgorithm cmeProbeAlgorithms[]={
    {"modern NLA1",hske_nl_aead_encrypt,hske_nl_aead_decrypt},
    {"NLA3-AEAD",hske_nla3_aead_encrypt,hske_nla3_aead_decrypt}
};

/* SHA-256(ciphertext || tag), in algorithm order, from the independent Python
   suite at e3a704256f62c38fa0b393d8dc8ab8c23080a10f. See the at-rest plan. */
static const struct
{
    size_t length;
    const char *digest[2];
} cmeProbeAnswers[]={
    { 0, {
        "07af8d03c2cd8d6e3a01b5a869766deabb018b37d15adc7599d34339d2bba0bc",
        "2fddf6493089f0da78cb2afe6b635397baf7612c7cf63d03eb684215ef767954",
    } },
    { 1, {
        "d7899f12b1097a3e2c8648a7a57fa66771c2714bf41947013f8a345e50b4348f",
        "8c5cb0d5a4c5429556d6ebbaf20f35a3ac624f4089dfa971b77c2baf6815e17c",
    } },
    { 31, {
        "b3d477c22333d28c00847e95e3d5bf6bf6f578bf3cadd7b7e751976aa3803a28",
        "7f750be7dec72a684fdfc772ac68e142a52184ece0844c40cdfa465101f9ba7f",
    } },
    { 32, {
        "11b0d04666caff02b13c1413d2a39c711b4631a7c19557bcef96625d37bf0c3e",
        "c9455b2a3e6957dc81d47497634341307a29f31cbb2c981aba2489c27e5e2448",
    } },
    { 33, {
        "d4208275df2b2acea0a901e32306dc5e9fd58081f9f09eca6c3a6a776d7452dd",
        "0e2615aa62e44e25bc7599ef6fa4a630f2cdc06280036c047a8fb7680924dec6",
    } },
    { 97, {
        "65b30f93103e9d03ebc99f7aaeee59ea2581a8ccebc697900faf2be355517031",
        "6a5615937e81b6e10119838769ada5b0b1ead66e79f564af4742d859e4722e62",
    } },
    { 4097, {
        "1012caa8010bab289d0d05b9964baa912ff509074a2826d50a20ff0fc9f93cb0",
        "5d54dc9f4712f7816c9c5311aaa5de31e5a6df9903b8f817fafe1c31ddd978d8",
    } },
};

typedef struct
{
    BitArray key,nonce;
    uint8_t aad[sizeof(cmeProbeAAD)-1],ciphertext[cmeProbeMaxBytes+1],tag[cmeProbeTagBytes+1];
} cmeProbeInput;

static int cmeProbeMatches(const cmeProbeInput *input, size_t length, const char *expected)
{
    static const char digits[]="0123456789abcdef";
    uint8_t bytes[cmeProbeMaxBytes+cmeProbeTagBytes],digest[32];
    char hex[65];
    unsigned int size=0;
    size_t i;
    memcpy(bytes,input->ciphertext,length);
    memcpy(bytes+length,input->tag,cmeProbeTagBytes);
    if (!EVP_Digest(bytes,length+cmeProbeTagBytes,digest,&size,EVP_sha256(),NULL) || size!=sizeof(digest))
        return(0);
    for (i=0;i<sizeof(digest);i++)
    {
        hex[2*i]=digits[digest[i]>>4];
        hex[2*i+1]=digits[digest[i]&15];
    }
    hex[64]=0;
    return(strcmp(hex,expected)==0);
}

static int cmeProbeRejects(cmeProbeOpen open, const cmeProbeInput *input, size_t length)
{
    uint8_t output[cmeProbeMaxBytes+1];
    size_t i;
    memset(output,cmeProbeSentinel,sizeof(output));
    if (open(&input->key,&input->nonce,input->aad,sizeof(input->aad),
        input->ciphertext,length,input->tag,output)) return(0);
    for (i=0;i<sizeof(output);i++) if (output[i]!=cmeProbeSentinel) return(0);
    return(1);
}

static const char *cmeProbeCase(size_t algorithm, size_t length, const char *expected)
{
    const cmeProbeAlgorithm *provider=&cmeProbeAlgorithms[algorithm];
    cmeProbeInput input={.key=BA_INIT,.nonce=BA_INIT};
    uint8_t plaintext[cmeProbeMaxBytes],output[cmeProbeMaxBytes+1];
    uint8_t *mutations[]={input.key.b,input.nonce.b,input.aad,input.tag,input.ciphertext};
    const char *fields[]={"key","nonce","associated data","tag","ciphertext"};
    size_t i,count=sizeof(mutations)/sizeof(mutations[0]);

    memcpy(input.aad,cmeProbeAAD,sizeof(input.aad));
    for (i=0;i<KEYBYTES;i++)
    {
        input.key.b[i]=(uint8_t)(0x10+3*i);
        input.nonce.b[i]=(uint8_t)((0xa0-5*i)^(length&255U));
    }
    for (i=0;i<length;i++) plaintext[i]=(uint8_t)(7*i+3);
    memset(input.ciphertext,cmeProbeSentinel,sizeof(input.ciphertext));
    memset(input.tag,cmeProbeSentinel,sizeof(input.tag));
    provider->seal(&input.key,&input.nonce,input.aad,sizeof(input.aad),plaintext,length,input.ciphertext,input.tag);
    if (input.ciphertext[length]!=cmeProbeSentinel || input.tag[cmeProbeTagBytes]!=cmeProbeSentinel ||
        !cmeProbeMatches(&input,length,expected)) return("ciphertext or tag vector");
    memset(output,cmeProbeSentinel,sizeof(output));
    if (!provider->open(&input.key,&input.nonce,input.aad,sizeof(input.aad),
        input.ciphertext,length,input.tag,output) || memcmp(output,plaintext,length) ||
        output[length]!=cmeProbeSentinel) return("plaintext readback");
    if (!cmeProbeRejects(cmeProbeAlgorithms[1-algorithm].open,&input,length)) return("other algorithm accepted");
    if (length && !cmeProbeRejects(provider->open,&input,length-1)) return("truncation");
    if (!length) count--;
    for (i=0;i<count;i++)
    {
        *mutations[i]^=1;
        if (!cmeProbeRejects(provider->open,&input,length)) return(fields[i]);
        *mutations[i]^=1;
    }
    return(NULL);
}

int main(void)
{
    size_t i,algorithm,length;
    for (i=0;i<sizeof(cmeProbeAnswers)/sizeof(cmeProbeAnswers[0]);i++)
    {
        length=cmeProbeAnswers[i].length;
        for (algorithm=0;algorithm<sizeof(cmeProbeAlgorithms)/sizeof(cmeProbeAlgorithms[0]);algorithm++)
        {
            const char *error=cmeProbeCase(algorithm,length,cmeProbeAnswers[i].digest[algorithm]);
            if (error)
            {
                fprintf(stderr,"FAIL %s (%zu bytes): %s\n",cmeProbeAlgorithms[algorithm].name,length,error);
                return(1);
            }
            printf("PASS %s (%zu bytes)\n",cmeProbeAlgorithms[algorithm].name,length);
        }
    }
    return(0);
}
