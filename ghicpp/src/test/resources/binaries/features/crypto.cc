// Crypto++'s class hierarchies, as a program that uses them sees them: its own interfaces, multiple
// inheritance through the algorithm and key templates, and virtual bases under the key and group classes.
// packages: libcrypto++-dev
// libs: -lcryptopp
#include <crypto++/aes.h>
#include <crypto++/base64.h>
#include <crypto++/ccm.h>
#include <crypto++/des.h>
#include <crypto++/dh.h>
#include <crypto++/eccrypto.h>
#include <crypto++/files.h>
#include <crypto++/filters.h>
#include <crypto++/gcm.h>
#include <crypto++/hex.h>
#include <crypto++/hmac.h>
#include <crypto++/modes.h>
#include <crypto++/oids.h>
#include <crypto++/osrng.h>
#include <crypto++/pssr.h>
#include <crypto++/rsa.h>
#include <crypto++/sha.h>
#include <crypto++/sha3.h>
#include <crypto++/blake2.h>
#include <crypto++/crc.h>
#include <crypto++/zlib.h>
#include <iostream>
#include <string>

using namespace CryptoPP;

// A filter of the program's own, deriving from the library's.
class Counter : public Bufferless<Filter> {
public:
    explicit Counter(BufferedTransformation *attachment = nullptr) { Detach(attachment); }
    size_t Put2(const byte *in, size_t length, int messageEnd, bool blocking) override {
        count += length;
        return AttachedTransformation()->Put2(in, length, messageEnd, blocking);
    }
    size_t count = 0;
};

static std::string hex(const std::string &in) {
    std::string out;
    StringSource(in, true, new HexEncoder(new StringSink(out)));
    return out;
}

static std::string digest(HashTransformation &hash, const std::string &msg) {
    std::string out;
    StringSource(msg, true, new HashFilter(hash, new StringSink(out)));
    return hex(out);
}

template <class MODE>
static std::string cipher(const SecByteBlock &key, const byte *iv, const std::string &plain) {
    typename MODE::Encryption enc;
    enc.SetKeyWithIV(key, key.size(), iv);
    std::string out;
    StringSource(plain, true, new StreamTransformationFilter(enc, new StringSink(out)));
    typename MODE::Decryption dec;
    dec.SetKeyWithIV(key, key.size(), iv);
    std::string back;
    StringSource(out, true, new StreamTransformationFilter(dec, new StringSink(back)));
    return back == plain ? hex(out) : "mismatch";
}

int main() {
    AutoSeededRandomPool rng;
    const std::string msg = "The quick brown fox jumps over the lazy dog";

    SHA256 sha256;
    SHA512 sha512;
    SHA3_256 sha3;
    BLAKE2b blake;
    CRC32 crc;
    for (HashTransformation *h : {(HashTransformation *)&sha256, (HashTransformation *)&sha512,
                                  (HashTransformation *)&sha3, (HashTransformation *)&blake, (HashTransformation *)&crc})
        std::cout << h->AlgorithmName() << " " << digest(*h, msg) << "\n";

    SecByteBlock key(AES::DEFAULT_KEYLENGTH);
    rng.GenerateBlock(key, key.size());
    byte iv[AES::BLOCKSIZE];
    rng.GenerateBlock(iv, sizeof iv);
    std::cout << cipher<CBC_Mode<AES>>(key, iv, msg).size() << " " << cipher<CTR_Mode<AES>>(key, iv, msg).size()
              << " " << cipher<CFB_Mode<AES>>(key, iv, msg).size() << "\n";
    SecByteBlock key3(DES_EDE3::DEFAULT_KEYLENGTH);
    rng.GenerateBlock(key3, key3.size());
    std::cout << cipher<CBC_Mode<DES_EDE3>>(key3, iv, msg).size() << "\n";

    GCM<AES>::Encryption gcm;
    gcm.SetKeyWithIV(key, key.size(), iv, sizeof iv);
    std::string sealed;
    StringSource(msg, true, new AuthenticatedEncryptionFilter(gcm, new StringSink(sealed)));
    std::cout << "gcm " << sealed.size() << "\n";

    HMAC<SHA256> hmac(key, key.size());
    std::cout << "hmac " << digest(hmac, msg) << "\n";

    RSA::PrivateKey priv;
    priv.GenerateRandomWithKeySize(rng, 1024);
    RSA::PublicKey pub(priv);
    RSAES_OAEP_SHA_Encryptor rsaEnc(pub);
    RSAES_OAEP_SHA_Decryptor rsaDec(priv);
    std::string rsaCipher, rsaBack;
    StringSource(msg, true, new PK_EncryptorFilter(rng, rsaEnc, new StringSink(rsaCipher)));
    StringSource(rsaCipher, true, new PK_DecryptorFilter(rng, rsaDec, new StringSink(rsaBack)));
    RSASS<PSS, SHA256>::Signer signer(priv);
    RSASS<PSS, SHA256>::Verifier verifier(pub);
    std::string signature;
    StringSource(msg, true, new SignerFilter(rng, signer, new StringSink(signature)));
    std::cout << "rsa " << (rsaBack == msg) << " " << verifier.VerifyMessage(
        (const byte *)msg.data(), msg.size(), (const byte *)signature.data(), signature.size()) << "\n";

    ECDSA<ECP, SHA256>::PrivateKey ecPriv;
    ecPriv.Initialize(rng, ASN1::secp256r1());
    ECDSA<ECP, SHA256>::PublicKey ecPub;
    ecPriv.MakePublicKey(ecPub);
    ECDSA<ECP, SHA256>::Signer ecSigner(ecPriv);
    ECDSA<ECP, SHA256>::Verifier ecVerifier(ecPub);
    std::string ecSig;
    StringSource(msg, true, new SignerFilter(rng, ecSigner, new StringSink(ecSig)));
    std::cout << "ecdsa " << ecVerifier.VerifyMessage(
        (const byte *)msg.data(), msg.size(), (const byte *)ecSig.data(), ecSig.size()) << "\n";

    DH dh;
    dh.AccessGroupParameters().Initialize(rng, 512);
    SecByteBlock dhPriv(dh.PrivateKeyLength()), dhPub(dh.PublicKeyLength());
    dh.GenerateKeyPair(rng, dhPriv, dhPub);
    std::cout << "dh " << dhPub.size() << "\n";

    std::string packed, b64;
    Counter *counter = new Counter(new StringSink(packed));
    StringSource(msg + msg + msg, true, new ZlibCompressor(counter));
    StringSource(packed, true, new Base64Encoder(new StringSink(b64), false));
    std::cout << "zlib " << packed.size() << " " << b64 << "\n";
    return 0;
}
