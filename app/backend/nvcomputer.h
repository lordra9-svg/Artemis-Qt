#pragma once

#include "nvhttp.h"
#include "nvaddress.h"

#include <QThread>
#include <QReadWriteLock>
#include <QSettings>
#include <QRunnable>

class CopySafeReadWriteLock : public QReadWriteLock
{
public:
    CopySafeReadWriteLock() = default;

    // Don't actually copy the QReadWriteLock
    CopySafeReadWriteLock(const CopySafeReadWriteLock&) : QReadWriteLock() {}
    CopySafeReadWriteLock& operator=(const CopySafeReadWriteLock &) { return *this; }
};

class NvComputer
{
    friend class PcMonitorThread;
    friend class ComputerManager;
    friend class PendingQuitTask;

private:
    void sortAppList();

    bool updateAppList(QVector<NvApp> newAppList, bool catalogComplete = true);

    bool pendingQuit;
    int pendingQuitRequestId = 0;
    bool pendingQuitDispatchCommitted = false;
    bool quitVerificationInFlight = false;
    int activeQuitTasks = 0;
    int activeCatalogFetches = 0;
    bool deleteRequested = false;
    bool deleteScheduled = false;

public:
    NvComputer() = default;

    // Caller is responsible for synchronizing read access to the other host
    NvComputer(const NvComputer&) = default;

    // Caller is responsible for synchronizing read access to the other host
    NvComputer& operator=(const NvComputer &) = default;

    explicit NvComputer(NvHTTP& http, QString serverInfo);

    explicit NvComputer(QSettings& settings);

    // Validates the required server-info document fields and returns the
    // host UUID; throws std::runtime_error for incomplete/malformed XML.
    static QString validateServerInfoDocument(const QString& serverInfo);

    // Process-wide monotonic timestamp used to order poll observations
    // against quit idle verification.
    static quint64 monotonicTimestamp();

    void
    setRemoteAddress(QHostAddress);

    bool
    update(const NvComputer& that);

    bool
    wake() const;

    enum ReachabilityType
    {
        RI_UNKNOWN,
        RI_LAN,
        RI_VPN,
    };

    ReachabilityType
    getActiveAddressReachability() const;

    QVector<NvAddress>
    uniqueAddresses() const;

    void
    serialize(QSettings& settings, bool serializeApps) const;

    // Caller is responsible for synchronizing read access to both hosts
    bool
    isEqualSerialized(const NvComputer& that) const;

    bool
    isAppListComplete() const;

    bool
    isDeletePending() const;

    // Caller must hold this->lock. Records that a filtered/empty catalog
    // observation could not confirm Direct Launch targets; returns true if
    // any retained preference state changed.
    bool
    markCatalogContinuityBroken();

    // Returns the app catalog and its completeness flag from one consistent
    // lock acquisition so readers cannot pair an old completeness flag with a
    // newer list. Callers must not already hold this computer's write lock.
    QVector<NvApp>
    snapshotAppList(bool* complete) const;

    // Returns the app catalog, completeness flag, and running app ID from one
    // consistent lock acquisition.
    QVector<NvApp>
    snapshotAppList(bool* complete, int* runningAppId,
                    quint64* catalogGeneration = nullptr) const;

    bool
    setRetainedDirectLaunchPreference(int appId, const QString& appUuid, bool directLaunch, bool liveAppPresent);

    bool
    setRetainedHiddenPreference(int appId, const QString& appUuid, bool hidden, bool liveAppPresent);

    enum PairState
    {
        PS_UNKNOWN,
        PS_PAIRED,
        PS_NOT_PAIRED
    };

    enum ComputerState
    {
        CS_UNKNOWN,
        CS_ONLINE,
        CS_OFFLINE
    };

    // Ephemeral traits
    ComputerState state;
    PairState pairState;
    NvAddress activeAddress;
    uint16_t activeHttpsPort;
    int currentGameId;
    quint64 runningStateGeneration = 0;
    quint64 runningStateObservationTimestamp = 0;
    quint64 verifiedIdleTimestamp = 0;
    quint64 catalogGeneration = 0;
    QString gfeVersion;
    QString appVersion;
    QVector<NvDisplayMode> displayModes;
    int maxLumaPixelsHEVC;
    int serverCodecModeSupport;
    QString gpuModel;
    bool isSupportedServerVersion;

    // Persisted traits
    NvAddress localAddress;
    NvAddress remoteAddress;
    NvAddress ipv6Address;
    NvAddress manualAddress;
    QByteArray macAddress;
    QString name;
    bool hasCustomName;
    QString uuid;
    QSslCertificate serverCert;
    QVector<NvApp> appList;
    bool isNvidiaServerSoftware;
    QStringList serverCommands;
    quint32 serverPermissions;
    // Remember to update isEqualSerialized() when adding fields here!
    QString apolloVersion;

    // Synchronization
    mutable CopySafeReadWriteLock lock;

private:
    uint16_t externalPort;
    QVector<NvApp> retainedAppPreferences;
    bool appListComplete = true;
};
