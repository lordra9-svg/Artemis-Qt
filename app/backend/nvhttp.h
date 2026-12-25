#pragma once

#include "identitymanager.h"
#include "nvapp.h"
#include "nvaddress.h"

#include <Limelight.h>

#include <QUrl>
#include <QNetworkAccessManager>
#include <QNetworkReply>

class NvComputer;

class NvDisplayMode
{
public:
    bool operator==(const NvDisplayMode& other) const
    {
        return width == other.width &&
                height == other.height &&
                refreshRate == other.refreshRate;
    }

    int width;
    int height;
    int refreshRate;
};
Q_DECLARE_TYPEINFO(NvDisplayMode, Q_PRIMITIVE_TYPE);

class GfeHttpResponseException : public std::exception
{
public:
    GfeHttpResponseException(int statusCode, QString message) :
        m_StatusCode(statusCode),
        m_StatusMessage(message),
        m_StatusMessageUtf8(message.toUtf8())
    {

    }

    const char* what() const throw()
    {
        return m_StatusMessageUtf8.constData();
    }

    const char* getStatusMessage() const
    {
        return m_StatusMessageUtf8.constData();
    }

    int getStatusCode() const
    {
        return m_StatusCode;
    }

    QString toQString() const
    {
        return m_StatusMessage + " (Error " + QString::number(m_StatusCode) + ")";
    }

private:
    int m_StatusCode;
    QString m_StatusMessage;
    QByteArray m_StatusMessageUtf8;
};

class QtNetworkReplyException : public std::exception
{
public:
    QtNetworkReplyException(QNetworkReply::NetworkError error, QString errorText) :
        m_Error(error),
        m_ErrorText(errorText),
        m_ErrorTextUtf8(errorText.toUtf8())
    {

    }

    const char* what() const throw()
    {
        return m_ErrorTextUtf8.constData();
    }

    const char* getErrorText() const
    {
        return m_ErrorTextUtf8.constData();
    }

    QNetworkReply::NetworkError getError() const
    {
        return m_Error;
    }

    QString toQString() const
    {
        return m_ErrorText + " (Error " + QString::number(m_Error) + ")";
    }

private:
    QNetworkReply::NetworkError m_Error;
    QString m_ErrorText;
    QByteArray m_ErrorTextUtf8;
};

class NvHTTP : public QObject
{
    Q_OBJECT

public:
    enum NvLogLevel {
        NVLL_NONE,
        NVLL_ERROR,
        NVLL_VERBOSE
    };

    explicit NvHTTP(NvAddress address, uint16_t httpsPort, QSslCertificate serverCert);

    explicit NvHTTP(NvComputer* computer);

    // Throws std::runtime_error if the server state is missing, unrecognized,
    // or a busy state lacks a valid current game ID.
    static
    int
    getCurrentGame(QString serverInfo);

    QString
    getServerInfo(NvLogLevel logLevel, bool fastFail = false);

    static
    void
    verifyResponseStatus(QString xml);

    static
    QString
    getXmlString(QString xml,
                 QString tagName);

    static
    QStringList
    getXmlArray(QString xml,
                QString tagName);

    static
    QByteArray
    getXmlStringFromHex(QString xml,
                        QString tagName);

    QString
    openConnectionToString(QUrl baseUrl,
                           QString command,
                           QString arguments,
                           int timeoutMs,
                           NvLogLevel logLevel = NvLogLevel::NVLL_VERBOSE);

    void setServerCert(QSslCertificate serverCert);

    void setAddress(NvAddress address);
    void setHttpsPort(uint16_t port);

    NvAddress address();

    QSslCertificate serverCert();

    uint16_t httpPort();

    uint16_t httpsPort();

    static
    QVector<int>
    parseQuad(QString quad);

    // Validates server-info/UUID and returns the host-reported running app
    // ID (0 if idle) plus optional observation timestamp/generation.
    int
    getVerifiedRunningApp(quint64* verifiedRunningStateGeneration = nullptr,
                          quint64* verifiedObservationTimestamp = nullptr);

    // Validates server-info/UUID and returns whether the host currently
    // reports the expected running numeric app ID. Same-ID successors cannot
    // be distinguished because host server-info only exposes currentgame.
    bool
    isRunningApp(int appId);

    // Verifies the host is idle using a fully validated server-info response
    // and returns the idle boundary timestamp/generation.
    bool
    isHostIdle(quint64* verifiedRunningStateGeneration = nullptr,
               quint64* verifiedIdleTimestamp = nullptr);

    void
    quitApp(quint64* verifiedRunningStateGeneration = nullptr,
            quint64* verifiedIdleTimestamp = nullptr);

    void
    startApp(QString verb,
             bool isGfe,
             int appId,
             QString appUuid,
             PSTREAM_CONFIGURATION streamConfig,
             bool sops,
             bool localAudio,
             int gamepadMask,
             bool persistGameControllersOnDisconnect,
             QString& rtspSessionUrl);

    // Sets *complete to false if any app record was skipped as incomplete;
    // a filtered catalog is non-authoritative for preference identity.
    QVector<NvApp>
    getAppList(bool* complete = nullptr);

    QImage
    getBoxArt(int appId);

    // Artemis clipboard sync endpoints (Apollo servers only)
    QString
    getClipboardContent();

    bool
    sendClipboardContent(const QString& content);

    // Server command methods are now handled through LiSendExecServerCmd in the moonlight-common-c library

    // Sets *complete to false if any display mode record was skipped as
    // incomplete.
    static
    QVector<NvDisplayMode>
    getDisplayModeList(QString serverInfo, bool* complete = nullptr);

    QUrl m_BaseUrlHttp;
    QUrl m_BaseUrlHttps;
private:
    void
    handleSslErrors(QNetworkReply* reply, const QList<QSslError>& errors);

    QNetworkReply*
    openConnection(QUrl baseUrl,
                   QString command,
                   QString arguments,
                   int timeoutMs,
                   NvLogLevel logLevel);

    NvAddress m_Address;
    QNetworkAccessManager m_Nam;
    QSslCertificate m_ServerCert;
    QString m_ExpectedServerUuid;
    NvComputer* m_Computer = nullptr;
};
