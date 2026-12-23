#include "nvpairingmanager.h"
#include "utils.h"

#include <stdexcept>

#include <openssl/bio.h>
#include <openssl/rand.h>
#include <openssl/pem.h>
#include <openssl/x509.h>
#include <openssl/evp.h>

namespace {

// ASN1_STRING_get_length() arrived in OpenSSL 4.1; the old int accessor is
// deprecated there but remains the only one on earlier releases.
int asn1StringLength(const ASN1_STRING *value)
{
#if defined(OPENSSL_VERSION_MAJOR) && \
    (OPENSSL_VERSION_MAJOR > 4 || (OPENSSL_VERSION_MAJOR == 4 && OPENSSL_VERSION_MINOR >= 1))
    return static_cast<int>(ASN1_STRING_get_length(value));
#else
    return ASN1_STRING_length(value);
#endif
}

}  // namespace

#define REQUEST_TIMEOUT_MS 5000
#define INTERACTIVE_PAIRING_TIMEOUT_MS 120000

NvPairingManager::NvPairingManager(NvComputer* computer) :
    m_Http(computer)
{
    QByteArray cert = IdentityManager::get()->getCertificate();
    BIO *bio = BIO_new_mem_buf(cert.data(), static_cast<int>(cert.size()));
    THROW_BAD_ALLOC_IF_NULL(bio);

    m_Cert = PEM_read_bio_X509(bio, nullptr, nullptr, nullptr);
    BIO_free_all(bio);
    if (m_Cert == nullptr)
    {
        throw std::runtime_error("Unable to load certificate");
    }

    QByteArray pk = IdentityManager::get()->getPrivateKey();
    bio = BIO_new_mem_buf(pk.data(), static_cast<int>(pk.size()));
    THROW_BAD_ALLOC_IF_NULL(bio);

    m_PrivateKey = PEM_read_bio_PrivateKey(bio, nullptr, nullptr, nullptr);
    BIO_free_all(bio);
    if (m_PrivateKey == nullptr)
    {
        throw std::runtime_error("Unable to load private key");
    }
}

NvPairingManager::~NvPairingManager()
{
    X509_free(m_Cert);
    EVP_PKEY_free(m_PrivateKey);
}

QByteArray
NvPairingManager::generateRandomBytes(int length)
{
    if (length <= 0) {
        return QByteArray();
    }

    QByteArray data(length, 0);
    if (RAND_bytes(reinterpret_cast<unsigned char*>(data.data()), length) != 1) {
        return QByteArray();
    }
    return data;
}

QByteArray
NvPairingManager::encrypt(const QByteArray& plaintext, const QByteArray& key)
{
    if (plaintext.isEmpty() || (plaintext.size() % 16) != 0 || key.size() != 16) {
        qWarning() << "Refusing invalid AES encryption input";
        return QByteArray();
    }

    QByteArray ciphertext(plaintext.size() + EVP_MAX_BLOCK_LENGTH, 0);
    EVP_CIPHER_CTX* cipher = EVP_CIPHER_CTX_new();
    THROW_BAD_ALLOC_IF_NULL(cipher);

    int ciphertextLen = 0;
    int finalLen = 0;
    bool ok = EVP_EncryptInit(cipher, EVP_aes_128_ecb(),
                              reinterpret_cast<const unsigned char*>(key.constData()), NULL) == 1 &&
              EVP_CIPHER_CTX_set_padding(cipher, 0) == 1 &&
              EVP_EncryptUpdate(cipher,
                                reinterpret_cast<unsigned char*>(ciphertext.data()),
                                &ciphertextLen,
                                reinterpret_cast<const unsigned char*>(plaintext.constData()),
                                plaintext.length()) == 1 &&
              EVP_EncryptFinal_ex(cipher,
                                  reinterpret_cast<unsigned char*>(ciphertext.data()) + ciphertextLen,
                                  &finalLen) == 1 &&
              ciphertextLen >= 0 && finalLen >= 0 &&
              ciphertextLen + finalLen == plaintext.size();

    EVP_CIPHER_CTX_free(cipher);

    if (!ok) {
        qWarning() << "Failed to encrypt pairing data";
        return QByteArray();
    }

    ciphertext.resize(ciphertextLen + finalLen);
    return ciphertext;
}

QByteArray
NvPairingManager::decrypt(const QByteArray& ciphertext, const QByteArray& key)
{
    if (ciphertext.isEmpty() || (ciphertext.size() % 16) != 0 || key.size() != 16) {
        qWarning() << "Refusing invalid AES decryption input";
        return QByteArray();
    }

    QByteArray plaintext(ciphertext.size() + EVP_MAX_BLOCK_LENGTH, 0);
    EVP_CIPHER_CTX* cipher = EVP_CIPHER_CTX_new();
    THROW_BAD_ALLOC_IF_NULL(cipher);

    int plaintextLen = 0;
    int finalLen = 0;
    bool ok = EVP_DecryptInit(cipher, EVP_aes_128_ecb(),
                              reinterpret_cast<const unsigned char*>(key.constData()), NULL) == 1 &&
              EVP_CIPHER_CTX_set_padding(cipher, 0) == 1 &&
              EVP_DecryptUpdate(cipher,
                                reinterpret_cast<unsigned char*>(plaintext.data()),
                                &plaintextLen,
                                reinterpret_cast<const unsigned char*>(ciphertext.constData()),
                                ciphertext.length()) == 1 &&
              EVP_DecryptFinal_ex(cipher,
                                  reinterpret_cast<unsigned char*>(plaintext.data()) + plaintextLen,
                                  &finalLen) == 1 &&
              plaintextLen >= 0 && finalLen >= 0 &&
              plaintextLen + finalLen == ciphertext.size();

    EVP_CIPHER_CTX_free(cipher);

    if (!ok) {
        qWarning() << "Failed to decrypt pairing data";
        return QByteArray();
    }

    plaintext.resize(plaintextLen + finalLen);
    return plaintext;
}

QByteArray
NvPairingManager::getSignatureFromPemCert(const QByteArray& certificate)
{
    if (certificate.isEmpty()) {
        return QByteArray();
    }

#if (OPENSSL_VERSION_NUMBER < 0x10100000L)
    BIO* bio = BIO_new_mem_buf(const_cast<char*>(certificate.data()), static_cast<int>(certificate.size()));
#else
    BIO* bio = BIO_new_mem_buf(certificate.data(), static_cast<int>(certificate.size()));
#endif
    THROW_BAD_ALLOC_IF_NULL(bio);

    X509* cert = PEM_read_bio_X509(bio, nullptr, nullptr, nullptr);
    BIO_free_all(bio);
    if (cert == nullptr) {
        qWarning() << "Failed to parse server certificate";
        return QByteArray();
    }

#if (OPENSSL_VERSION_NUMBER < 0x10002000L)
    ASN1_BIT_STRING *asnSignature = cert->signature;
#elif (OPENSSL_VERSION_NUMBER < 0x10100000L)
    ASN1_BIT_STRING *asnSignature = nullptr;
    X509_get0_signature(&asnSignature, NULL, cert);
#else
    const ASN1_BIT_STRING *asnSignature = nullptr;
    X509_get0_signature(&asnSignature, NULL, cert);
#endif

    QByteArray signature;
    if (asnSignature != nullptr) {
        const unsigned char* signatureData = ASN1_STRING_get0_data(asnSignature);
        int signatureLength = asn1StringLength(asnSignature);
        if (signatureData != nullptr && signatureLength > 0) {
            // ASN1_STRING is opaque in OpenSSL 4; these accessors work back to 1.1.0.
            signature = QByteArray(reinterpret_cast<const char*>(signatureData), signatureLength);
        }
    }

    X509_free(cert);

    return signature;
}

bool
NvPairingManager::verifySignature(const QByteArray& data, const QByteArray& signature, const QByteArray& serverCertificate)
{
    if (data.isEmpty() || signature.isEmpty() || serverCertificate.isEmpty()) {
        return false;
    }

#if (OPENSSL_VERSION_NUMBER < 0x10100000L)
    BIO* bio = BIO_new_mem_buf(const_cast<char*>(serverCertificate.data()), static_cast<int>(serverCertificate.size()));
#else
    BIO* bio = BIO_new_mem_buf(serverCertificate.data(), static_cast<int>(serverCertificate.size()));
#endif
    THROW_BAD_ALLOC_IF_NULL(bio);

    X509* cert = PEM_read_bio_X509(bio, nullptr, nullptr, nullptr);
    BIO_free_all(bio);
    if (cert == nullptr) {
        qWarning() << "Failed to parse server certificate";
        return false;
    }

    EVP_PKEY* pubKey = X509_get_pubkey(cert);
    if (pubKey == nullptr) {
        qWarning() << "Failed to extract server public key";
        X509_free(cert);
        return false;
    }

    EVP_MD_CTX* mdctx = EVP_MD_CTX_create();
    if (mdctx == nullptr) {
        EVP_PKEY_free(pubKey);
        X509_free(cert);
        return false;
    }

    bool verified = false;
    if (EVP_DigestVerifyInit(mdctx, nullptr, EVP_sha256(), nullptr, pubKey) == 1 &&
        EVP_DigestVerifyUpdate(mdctx, data.data(), data.length()) == 1 &&
        EVP_DigestVerifyFinal(mdctx, reinterpret_cast<unsigned char*>(const_cast<char*>(signature.data())), signature.length()) > 0) {
        verified = true;
    }

    EVP_PKEY_free(pubKey);
    EVP_MD_CTX_destroy(mdctx);
    X509_free(cert);

    return verified;
}

QByteArray
NvPairingManager::signMessage(const QByteArray& message)
{
    EVP_MD_CTX *ctx = EVP_MD_CTX_create();
    THROW_BAD_ALLOC_IF_NULL(ctx);

    EVP_DigestSignInit(ctx, NULL, EVP_sha256(), NULL, m_PrivateKey);
    EVP_DigestSignUpdate(ctx, reinterpret_cast<unsigned char*>(const_cast<char*>(message.data())), message.length());

    size_t signatureLength = 0;
    EVP_DigestSignFinal(ctx, NULL, &signatureLength);

    QByteArray signature((int)signatureLength, 0);
    EVP_DigestSignFinal(ctx, reinterpret_cast<unsigned char*>(signature.data()), &signatureLength);

    EVP_MD_CTX_destroy(ctx);

    return signature;
}

QByteArray
NvPairingManager::saltPin(const QByteArray& salt, QString pin)
{
    return QByteArray().append(salt).append(pin.toLatin1());
}

NvPairingManager::PairState
NvPairingManager::pair(QString appVersion, QString pin, QSslCertificate& serverCert)
{
    const QVector<int> serverVersion = NvHTTP::parseQuad(appVersion);
    if (serverVersion.isEmpty()) {
        qCritical() << "Invalid or missing server application version";
        return PairState::FAILED;
    }
    int serverMajorVersion = serverVersion.at(0);
    qInfo() << "Pairing with server generation:" << serverMajorVersion;

    QCryptographicHash::Algorithm hashAlgo;
    int hashLength;
    if (serverMajorVersion >= 7)
    {
        // Gen 7+ uses SHA-256 hashing
        hashAlgo = QCryptographicHash::Sha256;
        hashLength = 32;
    }
    else
    {
        // Prior to Gen 7 uses SHA-1 hashing
        hashAlgo = QCryptographicHash::Sha1;
        hashLength = 20;
    }

    QByteArray salt = generateRandomBytes(16);
    if (salt.size() != 16) {
        qCritical() << "Failed to generate pairing salt";
        return PairState::FAILED;
    }
    QByteArray saltedPin = saltPin(salt, pin);

    QByteArray aesKey = QCryptographicHash::hash(saltedPin, hashAlgo).left(16);

    QString getCert;
    try {
        getCert = m_Http.openConnectionToString(m_Http.m_BaseUrlHttp,
                                                "pair",
                                                "devicename=roth&updateState=1&phrase=getservercert&salt=" +
                                                salt.toHex() + "&clientcert=" + IdentityManager::get()->getCertificate().toHex(),
                                                INTERACTIVE_PAIRING_TIMEOUT_MS,
                                                NvHTTP::NVLL_NONE);
    } catch (const QtNetworkReplyException& e) {
        qWarning() << "Pairing getservercert failed:" << e.toQString()
                   << "- sending unpair";
        try {
            m_Http.openConnectionToString(m_Http.m_BaseUrlHttp, "unpair", nullptr,
                                          REQUEST_TIMEOUT_MS);
        } catch (const std::exception& unpairError) {
            qWarning() << "Failed to send unpair after getservercert failure:"
                       << unpairError.what();
        } catch (...) {
            qWarning() << "Failed to send unpair after getservercert failure";
        }
        throw;
    }
    NvHTTP::verifyResponseStatus(getCert);
    if (NvHTTP::getXmlString(getCert, "paired") != "1")
    {
        qCritical() << "Failed pairing at stage #1";
        return PairState::FAILED;
    }

    QByteArray serverCertStr = NvHTTP::getXmlStringFromHex(getCert, "plaincert");
    if (serverCertStr == nullptr)
    {
        qCritical() << "Server likely already pairing";
        m_Http.openConnectionToString(m_Http.m_BaseUrlHttp, "unpair", nullptr, REQUEST_TIMEOUT_MS);
        return PairState::ALREADY_IN_PROGRESS;
    }

    QSslCertificate unverifiedServerCert = QSslCertificate(serverCertStr);
    if (unverifiedServerCert.isNull()) {
        Q_ASSERT(!unverifiedServerCert.isNull());

        qCritical() << "Failed to parse plaincert";
        m_Http.openConnectionToString(m_Http.m_BaseUrlHttp, "unpair", nullptr, REQUEST_TIMEOUT_MS);
        return PairState::FAILED;
    }

    // Pin this cert for TLS until pairing is complete. If successful, we will propagate
    // the cert into the NvComputer object and persist it.
    m_Http.setServerCert(unverifiedServerCert);

    QByteArray randomChallenge = generateRandomBytes(16);
    if (randomChallenge.size() != 16) {
        qCritical() << "Failed to generate pairing challenge";
        m_Http.openConnectionToString(m_Http.m_BaseUrlHttp, "unpair", nullptr, REQUEST_TIMEOUT_MS);
        return PairState::FAILED;
    }
    QByteArray encryptedChallenge = encrypt(randomChallenge, aesKey);
    if (encryptedChallenge.isEmpty()) {
        qCritical() << "Failed to encrypt pairing challenge";
        m_Http.openConnectionToString(m_Http.m_BaseUrlHttp, "unpair", nullptr, REQUEST_TIMEOUT_MS);
        return PairState::FAILED;
    }
    QString challengeXml = m_Http.openConnectionToString(m_Http.m_BaseUrlHttp,
                                                         "pair",
                                                         "devicename=roth&updateState=1&clientchallenge=" +
                                                         encryptedChallenge.toHex(),
                                                         REQUEST_TIMEOUT_MS,
                                                         NvHTTP::NVLL_NONE);
    NvHTTP::verifyResponseStatus(challengeXml);
    if (NvHTTP::getXmlString(challengeXml, "paired") != "1")
    {
        qCritical() << "Failed pairing at stage #2";
        m_Http.openConnectionToString(m_Http.m_BaseUrlHttp, "unpair", nullptr, REQUEST_TIMEOUT_MS);
        return PairState::FAILED;
    }

    QByteArray encryptedChallengeResponse = NvHTTP::getXmlStringFromHex(challengeXml, "challengeresponse");
    if (encryptedChallengeResponse.isEmpty() || (encryptedChallengeResponse.size() % 16) != 0) {
        qCritical() << "Failed pairing at stage #2 (invalid challenge response)";
        m_Http.openConnectionToString(m_Http.m_BaseUrlHttp, "unpair", nullptr, REQUEST_TIMEOUT_MS);
        return PairState::FAILED;
    }
    QByteArray challengeResponseData = decrypt(encryptedChallengeResponse, aesKey);
    if (challengeResponseData.size() < hashLength + 16) {
        qCritical() << "Failed pairing at stage #2 (short challenge response)";
        m_Http.openConnectionToString(m_Http.m_BaseUrlHttp, "unpair", nullptr, REQUEST_TIMEOUT_MS);
        return PairState::FAILED;
    }

    QByteArray clientSecretData = generateRandomBytes(16);
    if (clientSecretData.size() != 16) {
        qCritical() << "Failed to generate client pairing secret";
        m_Http.openConnectionToString(m_Http.m_BaseUrlHttp, "unpair", nullptr, REQUEST_TIMEOUT_MS);
        return PairState::FAILED;
    }
    QByteArray challengeResponse;
    QByteArray serverResponse(challengeResponseData.constData(), hashLength);

#if (OPENSSL_VERSION_NUMBER < 0x10002000L)
    ASN1_BIT_STRING *asnSignature = m_Cert->signature;
#elif (OPENSSL_VERSION_NUMBER < 0x10100000L)
    ASN1_BIT_STRING *asnSignature = nullptr;
    X509_get0_signature(&asnSignature, NULL, m_Cert);
#else
    const ASN1_BIT_STRING *asnSignature = nullptr;
    X509_get0_signature(&asnSignature, NULL, m_Cert);
#endif

    if (asnSignature == nullptr || ASN1_STRING_get0_data(asnSignature) == nullptr || asn1StringLength(asnSignature) <= 0) {
        qCritical() << "Failed to read client certificate signature";
        m_Http.openConnectionToString(m_Http.m_BaseUrlHttp, "unpair", nullptr, REQUEST_TIMEOUT_MS);
        return PairState::FAILED;
    }

    challengeResponse.append(challengeResponseData.constData() + hashLength, 16);
    challengeResponse.append(reinterpret_cast<const char*>(ASN1_STRING_get0_data(asnSignature)),
                             asn1StringLength(asnSignature));
    challengeResponse.append(clientSecretData);

    QByteArray paddedHash = QCryptographicHash::hash(challengeResponse, hashAlgo);
    paddedHash.resize(32);
    QByteArray encryptedChallengeResponseHash = encrypt(paddedHash, aesKey);
    if (encryptedChallengeResponseHash.isEmpty()) {
        qCritical() << "Failed pairing at stage #3 (challenge response encryption failed)";
        m_Http.openConnectionToString(m_Http.m_BaseUrlHttp, "unpair", nullptr, REQUEST_TIMEOUT_MS);
        return PairState::FAILED;
    }
    QString respXml = m_Http.openConnectionToString(m_Http.m_BaseUrlHttp,
                                                    "pair",
                                                    "devicename=roth&updateState=1&serverchallengeresp=" +
                                                    encryptedChallengeResponseHash.toHex(),
                                                    REQUEST_TIMEOUT_MS,
                                                    NvHTTP::NVLL_NONE);
    NvHTTP::verifyResponseStatus(respXml);
    if (NvHTTP::getXmlString(respXml, "paired") != "1")
    {
        qCritical() << "Failed pairing at stage #3";
        m_Http.openConnectionToString(m_Http.m_BaseUrlHttp, "unpair", nullptr, REQUEST_TIMEOUT_MS);
        return PairState::FAILED;
    }

    QByteArray pairingSecret = NvHTTP::getXmlStringFromHex(respXml, "pairingsecret");
    if (pairingSecret.size() <= 16) {
        qCritical() << "Failed pairing at stage #3 (invalid pairing secret)";
        m_Http.openConnectionToString(m_Http.m_BaseUrlHttp, "unpair", nullptr, REQUEST_TIMEOUT_MS);
        return PairState::FAILED;
    }
    QByteArray serverSecret = pairingSecret.left(16);
    QByteArray serverSignature = pairingSecret.mid(16);

    if (!verifySignature(serverSecret,
                         serverSignature,
                         serverCertStr))
    {
        qCritical() << "MITM detected";
        m_Http.openConnectionToString(m_Http.m_BaseUrlHttp, "unpair", nullptr, REQUEST_TIMEOUT_MS);
        return PairState::FAILED;
    }

    QByteArray expectedResponseData;
    expectedResponseData.append(randomChallenge);
    expectedResponseData.append(getSignatureFromPemCert(serverCertStr));
    expectedResponseData.append(serverSecret);
    if (QCryptographicHash::hash(expectedResponseData, hashAlgo) != serverResponse)
    {
        qCritical() << "Incorrect PIN";
        m_Http.openConnectionToString(m_Http.m_BaseUrlHttp, "unpair", nullptr, REQUEST_TIMEOUT_MS);
        return PairState::PIN_WRONG;
    }

    QByteArray clientPairingSecret;
    clientPairingSecret.append(clientSecretData);
    clientPairingSecret.append(signMessage(clientSecretData));

    QString secretRespXml = m_Http.openConnectionToString(m_Http.m_BaseUrlHttp,
                                                          "pair",
                                                          "devicename=roth&updateState=1&clientpairingsecret=" +
                                                          clientPairingSecret.toHex(),
                                                          REQUEST_TIMEOUT_MS,
                                                          NvHTTP::NVLL_NONE);
    NvHTTP::verifyResponseStatus(secretRespXml);
    if (NvHTTP::getXmlString(secretRespXml, "paired") != "1")
    {
        qCritical() << "Failed pairing at stage #4";
        m_Http.openConnectionToString(m_Http.m_BaseUrlHttp, "unpair", nullptr, REQUEST_TIMEOUT_MS);
        return PairState::FAILED;
    }

    QString pairChallengeXml = m_Http.openConnectionToString(m_Http.m_BaseUrlHttps,
                                                             "pair",
                                                             "devicename=roth&updateState=1&phrase=pairchallenge",
                                                             REQUEST_TIMEOUT_MS);
    NvHTTP::verifyResponseStatus(pairChallengeXml);
    if (NvHTTP::getXmlString(pairChallengeXml, "paired") != "1")
    {
        qCritical() << "Failed pairing at stage #5";
        m_Http.openConnectionToString(m_Http.m_BaseUrlHttp, "unpair", nullptr, REQUEST_TIMEOUT_MS);
        return PairState::FAILED;
    }

    serverCert = std::move(unverifiedServerCert);
    return PairState::PAIRED;
}
