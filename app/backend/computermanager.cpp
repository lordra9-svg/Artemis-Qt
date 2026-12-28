#include "computermanager.h"
#include "boxartmanager.h"
#include "nvhttp.h"
#include "nvpairingmanager.h"
#include "otppairingmanager.h"
#include "identitymanager.h"

#include <Limelight.h>
#include <QtEndian>

#include <QThread>
#include <QThreadPool>
#include <QCoreApplication>
#include <QCryptographicHash>
#include <QRandomGenerator>
#include <QRegularExpression>
#include <QSet>

#include <exception>
#include <memory>
#include <random>
#include <utility>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/bio.h>
#include <openssl/x509.h>

#define SER_HOSTS "hosts"
#define SER_HOSTS_BACKUP "hostsbackup"
#define SER_HIDDEN_PRESENTATION "hiddenpresentation"
#define SER_HIDDEN_PRESENTATION_BACKUP "hiddenpresentationbackup"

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

bool hasDuplicateNonzeroAppIds(const QVector<NvApp>& appList)
{
    QSet<int> seenIds;
    for (const NvApp& app : appList) {
        if (app.id == 0) {
            continue;
        }
        if (seenIds.contains(app.id)) {
            return true;
        }
        seenIds.insert(app.id);
    }
    return false;
}

HiddenPresentationState buildHiddenPresentationState(const QVector<NvApp>& appList)
{
    HiddenPresentationState state;
    for (const NvApp& app : appList) {
        if (!app.uuid.isEmpty()) {
            state.catalogUuidCounts[app.uuid]++;
        }
        const QString idNameKey =
                QString::number(app.id) + QLatin1Char('\n') + app.name;
        state.catalogIdNameCounts[idNameKey]++;
        if (app.hidden) {
            state.verifiedHiddenApps.append(app);
        }
    }
    return state;
}

}  // namespace

class PcMonitorThread : public QThread
{
    Q_OBJECT

#define TRIES_BEFORE_OFFLINING 2
#define POLLS_PER_APPLIST_FETCH 10

public:
    PcMonitorThread(ComputerManager* computerManager, NvComputer* computer)
        : m_ComputerManager(computerManager), m_Computer(computer)
    {
        setObjectName("Polling thread for " + computer->name);
    }

private:
    bool tryPollComputer(NvAddress address, bool& changed)
    {
        NvHTTP http(address, 0, m_Computer->serverCert);

        QString serverInfo;
        try {
            serverInfo = http.getServerInfo(NvHTTP::NvLogLevel::NVLL_NONE, true);
        } catch (...) {
            return false;
        }
        const quint64 observationTimestamp = NvComputer::monotonicTimestamp();

        try {
            NvComputer newState(http, serverInfo);
            newState.runningStateObservationTimestamp = observationTimestamp;

            // Ensure the machine that responded is the one we intended to contact
            if (m_Computer->uuid != newState.uuid) {
                qInfo() << "Found unexpected PC" << newState.name << "looking for" << m_Computer->name;
                return false;
            }

            changed = m_Computer->update(newState);
            return true;
        } catch (...) {
            qWarning() << "Failed to parse server info for" << m_Computer->name;
            return false;
        }
    }

    bool updateAppList(bool& changed)
    {
        NvHTTP http(m_Computer);

        QVector<NvApp> appList;
        bool appListComplete = true;
        bool catalogRejected = false;
        QString rejectionReason;

        try {
            appList = http.getAppList(&appListComplete);
        } catch (const QtNetworkReplyException& e) {
            switch (e.getError()) {
            case QNetworkReply::ContentAccessDenied:
            case QNetworkReply::ContentOperationNotPermittedError:
            case QNetworkReply::ContentNotFoundError:
            case QNetworkReply::AuthenticationRequiredError:
            case QNetworkReply::ContentConflictError:
            case QNetworkReply::ContentGoneError:
            case QNetworkReply::ProtocolInvalidOperationError:
            case QNetworkReply::UnknownContentError:
            case QNetworkReply::InternalServerError:
            case QNetworkReply::OperationNotImplementedError:
            case QNetworkReply::ServiceUnavailableError:
            case QNetworkReply::UnknownServerError:
                // HTTP content/server errors mean the host rejected the app
                // list itself rather than being unreachable.
                catalogRejected = true;
                rejectionReason = e.toQString();
                break;
            default:
                // Transport failures are handled by the polling/online state
                // and must not masquerade as an authoritative catalog
                // rejection.
                qWarning() << "App list request failed for" << m_Computer->name << ":" << e.toQString();
                return false;
            }
        } catch (const GfeHttpResponseException& e) {
            if (e.getStatusCode() == 401 &&
                    QString::fromUtf8(e.getStatusMessage()) == QStringLiteral("Server certificate mismatch")) {
                // TLS handshake failure is a connection problem, not a
                // server-provided catalog response.
                return false;
            }
            catalogRejected = true;
            rejectionReason = e.toQString();
        } catch (const std::exception& e) {
            catalogRejected = true;
            rejectionReason = QString::fromUtf8(e.what());
        } catch (...) {
            catalogRejected = true;
            rejectionReason = QStringLiteral("invalid app list response");
        }

        QWriteLocker lock(&m_Computer->lock);

        auto markCatalogIncomplete = [&]() {
            // Keep cached display rows, but make them non-authoritative so
            // stale Direct Launch/manual launch and preference edits are
            // blocked until a complete catalog is accepted. Advance the
            // catalog generation even when cached rows/completeness are
            // unchanged so rejected refreshes invalidate prior authority tokens.
            changed = m_Computer->updateAppList(m_Computer->appList, false);
            const bool continuityChanged = m_Computer->markCatalogContinuityBroken();
            changed = changed || continuityChanged;
            ++m_Computer->catalogGeneration;
            return true;
        };

        if (catalogRejected) {
            qWarning() << "Rejecting invalid app list response for"
                       << m_Computer->name << ":" << rejectionReason;
            return markCatalogIncomplete();
        }

        if (appList.isEmpty()) {
            // Incomplete records or an empty response keep cached rows for
            // display but mark the catalog non-authoritative so a dropped
            // target cannot remain authorized for Direct Launch.
            return markCatalogIncomplete();
        }
        if (!ComputerManager::isAppListAdmissible(appList, m_Computer->apolloVersion)) {
            qWarning() << "Rejecting app list with duplicate app IDs for non-Apollo host" << m_Computer->name;
            return markCatalogIncomplete();
        }
        changed = m_Computer->updateAppList(appList, appListComplete);
        if (appListComplete && !m_Computer->deleteRequested &&
                m_ComputerManager != nullptr) {
            // Publish while still holding the computer lock so a concurrent
            // Hidden edit cannot interleave between copying the accepted
            // catalog and updating the shared history.
            m_ComputerManager->setHiddenPresentationState(
                    m_Computer->uuid,
                    buildHiddenPresentationState(m_Computer->appList));
        }
        return true;
    }

    void run() override
    {
        // Always fetch the applist the first time
        int pollsSinceLastAppListFetch = POLLS_PER_APPLIST_FETCH;
        while (!isInterruptionRequested()) {
            bool stateChanged = false;
            bool online = false;
            bool wasOnline = m_Computer->state == NvComputer::CS_ONLINE;
            for (int i = 0; i < (wasOnline ? TRIES_BEFORE_OFFLINING : 1) && !online; i++) {
                for (auto& address : m_Computer->uniqueAddresses()) {
                    if (isInterruptionRequested()) {
                        return;
                    }

                    if (tryPollComputer(address, stateChanged)) {
                        if (!wasOnline) {
                            qInfo() << m_Computer->name << "is now online at" << m_Computer->activeAddress.toString();
                        }
                        online = true;
                        break;
                    }
                }
            }

            // Check if we failed after all retry attempts
            // Note: we don't need to acquire the read lock here,
            // because we're on the writing thread.
            if (!online && m_Computer->state != NvComputer::CS_OFFLINE) {
                qInfo() << m_Computer->name << "is now offline";
                m_Computer->state = NvComputer::CS_OFFLINE;
                stateChanged = true;
            }

            // Grab the applist if it's empty or it's been long enough that we need to refresh
            pollsSinceLastAppListFetch++;
            if (m_Computer->state == NvComputer::CS_ONLINE &&
                    m_Computer->pairState == NvComputer::PS_PAIRED &&
                    (m_Computer->appList.isEmpty() || pollsSinceLastAppListFetch >= POLLS_PER_APPLIST_FETCH)) {
                // Notify prior to the app list poll since it may take a while, and we don't
                // want to delay onlining of a machine, especially if we already have a cached list.
                if (stateChanged) {
                    emit computerStateChanged(m_Computer);
                    stateChanged = false;
                }

                if (updateAppList(stateChanged)) {
                    pollsSinceLastAppListFetch = 0;
                }
            }

            if (stateChanged) {
                // Tell anyone listening that we've changed state
                emit computerStateChanged(m_Computer);
            }

            // Wait a bit to poll again, but do it in 100 ms chunks
            // so we can be interrupted reasonably quickly.
            // FIXME: QWaitCondition would be better.
            for (int i = 0; i < 30 && !isInterruptionRequested(); i++) {
                QThread::msleep(100);
            }
        }
    }

signals:
   void computerStateChanged(NvComputer* computer);

private:
    ComputerManager* m_ComputerManager;
    NvComputer* m_Computer;
};

std::atomic_bool ComputerManager::s_ShuttingDown{false};

void ComputerManager::setShuttingDown(bool shuttingDown)
{
    s_ShuttingDown.store(shuttingDown, std::memory_order_relaxed);
}

bool ComputerManager::isShuttingDown()
{
    return s_ShuttingDown.load(std::memory_order_relaxed);
}

bool ComputerManager::isApplicationShuttingDown() const
{
    return s_ShuttingDown.load(std::memory_order_relaxed);
}

ComputerManager::ComputerManager(StreamingPreferences* prefs)
    : m_Prefs(prefs),
      m_PollingRef(0),
      m_MdnsBrowser(nullptr),
      m_CompatFetcher(nullptr),
      m_NeedsDelayedFlush(false)
{
    QSettings settings;

    // If there's a hosts backup copy, we must have failed to commit
    // a previous update before exiting. Restore the backup now.
    bool usingBackup = true;
    int hosts = settings.beginReadArray(SER_HOSTS_BACKUP);
    if (hosts == 0) {
        // If there's no host backup, read from the primary location.
        settings.endArray();
        usingBackup = false;
        hosts = settings.beginReadArray(SER_HOSTS);
    }

    // Inflate our hosts from QSettings
    for (int i = 0; i < hosts; i++) {
        settings.setArrayIndex(i);
        NvComputer* computer = new NvComputer(settings);
        m_KnownHosts[computer->uuid] = computer;
        m_LastSerializedHosts[computer->uuid] = *computer;

        // Seed GUI hidden-presentation history from the restored complete
        // catalog before polling can replace it with an incomplete filtered
        // refresh (which intentionally skips backend retained preferences).
        bool appListComplete = false;
        const QVector<NvApp> restoredApps = computer->snapshotAppList(&appListComplete);
        bool hasRestoredHiddenChoice = false;
        for (const NvApp& app : restoredApps) {
            if (app.hidden) {
                hasRestoredHiddenChoice = true;
                break;
            }
        }
        if (!restoredApps.isEmpty() &&
                (appListComplete || hasRestoredHiddenChoice)) {
            // Complete catalogs are authoritative; legacy/incomplete saved
            // catalogs may still carry saved Hidden choices without an
            // applistcomplete marker. Seed presentation-only history here while
            // keeping catalog authority false and retained prefs untouched.
            m_HiddenPresentationStates[computer->uuid] =
                    buildHiddenPresentationState(restoredApps);
        }
    }
    settings.endArray();

    // Restore persisted GUI hidden-presentation history for hosts whose
    // saved catalog is incomplete (complete catalogs above are authoritative).
    const QString hiddenPresentationKey = usingBackup
            ? SER_HIDDEN_PRESENTATION_BACKUP : SER_HIDDEN_PRESENTATION;
    const int hiddenPresentationCount = settings.beginReadArray(hiddenPresentationKey);
    for (int i = 0; i < hiddenPresentationCount; i++) {
        settings.setArrayIndex(i);
        const QString hostUuid = settings.value("uuid").toString();
        NvComputer* computer = m_KnownHosts.value(hostUuid);
        if (computer == nullptr || computer->isAppListComplete()) {
            continue;
        }
        HiddenPresentationState state;
        int hiddenAppCount = settings.beginReadArray("hiddenapps");
        for (int j = 0; j < hiddenAppCount; j++) {
            settings.setArrayIndex(j);
            state.verifiedHiddenApps.append(NvApp(settings));
        }
        settings.endArray();
        int uuidCount = settings.beginReadArray("uuidcounts");
        for (int j = 0; j < uuidCount; j++) {
            settings.setArrayIndex(j);
            const QString key = settings.value("key").toString();
            if (!key.isEmpty()) {
                state.catalogUuidCounts[key] = settings.value("count").toInt();
            }
        }
        settings.endArray();
        int idNameCount = settings.beginReadArray("idnamecounts");
        for (int j = 0; j < idNameCount; j++) {
            settings.setArrayIndex(j);
            const QString key = settings.value("key").toString();
            if (!key.isEmpty()) {
                state.catalogIdNameCounts[key] = settings.value("count").toInt();
            }
        }
        settings.endArray();
        m_HiddenPresentationStates[hostUuid] = state;
    }
    settings.endArray();

    // Fetch latest compatibility data asynchronously
    m_CompatFetcher.start();

    // Start the delayed flush thread to handle saveHosts() calls
    m_DelayedFlushThread = new DelayedFlushThread(this);
    m_DelayedFlushThread->start();

    // To quit in a timely manner, we must block additional requests
    // after we receive the aboutToQuit() signal. This is necessary
    // because NvHTTP uses aboutToQuit() to abort requests in progress
    // while quitting, however this is a one time signal - additional
    // requests would not be aborted and block termination.
    connect(QCoreApplication::instance(), &QCoreApplication::aboutToQuit, this, &ComputerManager::handleAboutToQuit);
}

ComputerManager::~ComputerManager()
{
    // Join polling threads before stopping the delayed flush thread so any
    // final Hidden history publication from an in-flight complete poll is
    // included in the final persisted flush. Join outside m_Lock so polling
    // workers publishing history (which needs the separate history mutex) can
    // finish without deadlocking the destructor.
    QList<ComputerPollingEntry*> pollEntries;
    {
        QWriteLocker lock(&m_Lock);
        pollEntries = m_PollEntries.values();
        m_PollEntries.clear();
    }
    for (ComputerPollingEntry* entry : pollEntries) {
        delete entry;
    }

    // Request a final flush while the delayed flush thread is still running,
    // then stop and join it before taking m_Lock for final destruction.
    if (m_DelayedFlushThread != nullptr && m_DelayedFlushThread->isRunning()) {
        saveHosts();
    }
    if (m_DelayedFlushThread != nullptr) {
        // Wake the delayed flush thread
        m_DelayedFlushThread->requestInterruption();
        m_DelayedFlushCondition.wakeOne();

        // Wait for it to terminate (and finish any pending flush)
        m_DelayedFlushThread->wait();
        delete m_DelayedFlushThread;
        m_DelayedFlushThread = nullptr;

        // Delayed flushes should have completed by now
        Q_ASSERT(!m_NeedsDelayedFlush);
    }

    QWriteLocker lock(&m_Lock);

    // Delete machines that haven't been resolved yet
    while (!m_PendingResolution.isEmpty()) {
        MdnsPendingComputer* computer = m_PendingResolution.first();
        delete computer;
        m_PendingResolution.removeFirst();
    }

    // Delete the browser to stop discovery
    delete m_MdnsBrowser;
    m_MdnsBrowser = nullptr;

    // Destroy all NvComputer objects now that polling is halted
    for (NvComputer* computer : m_KnownHosts) {
        delete computer;
    }
}

void DelayedFlushThread::run() {
    for (;;) {
        // Wait for a delayed flush request or an interruption
        {
            QMutexLocker locker(&m_ComputerManager->m_DelayedFlushMutex);

            while (!QThread::currentThread()->isInterruptionRequested() && !m_ComputerManager->m_NeedsDelayedFlush) {
                m_ComputerManager->m_DelayedFlushCondition.wait(&m_ComputerManager->m_DelayedFlushMutex);
            }

            // Bail without flushing if we woke up for an interruption alone.
            // If we have both an interruption and a flush request, do the flush.
            if (!m_ComputerManager->m_NeedsDelayedFlush) {
                Q_ASSERT(QThread::currentThread()->isInterruptionRequested());
                break;
            }

            // Reset the delayed flush flag to ensure any racing saveHosts() call will set it again
            m_ComputerManager->m_NeedsDelayedFlush = false;

            // Update the last serialized hosts map under the delayed flush mutex
            m_ComputerManager->m_LastSerializedHosts.clear();
            for (const NvComputer* computer : m_ComputerManager->m_KnownHosts) {
                // Copy the current state of the NvComputer to allow us to check later if we need
                // to serialize it again when attribute updates occur.
                QReadLocker computerLock(&computer->lock);
                m_ComputerManager->m_LastSerializedHosts[computer->uuid] = *computer;
            }
        }

        // Perform the flush
        {
            QSettings settings;

            // First, write to the backup location
            {
                QReadLocker lock(&m_ComputerManager->m_Lock);
                settings.beginWriteArray(SER_HOSTS_BACKUP);
                int i = 0;
                for (const NvComputer* computer : m_ComputerManager->m_KnownHosts) {
                    settings.setArrayIndex(i++);
                    computer->serialize(settings, false);
                }
                settings.endArray();
                m_ComputerManager->saveHiddenPresentationStates(
                        settings, SER_HIDDEN_PRESENTATION_BACKUP);
            }

            // Next, write to the primary location
            settings.remove(SER_HOSTS);
            {
                QReadLocker lock(&m_ComputerManager->m_Lock);
                settings.beginWriteArray(SER_HOSTS);
                int i = 0;
                for (const NvComputer* computer : m_ComputerManager->m_KnownHosts) {
                    settings.setArrayIndex(i++);
                    computer->serialize(settings, true);
                }
                settings.endArray();
                m_ComputerManager->saveHiddenPresentationStates(
                        settings, SER_HIDDEN_PRESENTATION);
            }

            // Finally, delete the backup copy
            settings.remove(SER_HOSTS_BACKUP);
            settings.remove(SER_HIDDEN_PRESENTATION_BACKUP);
        }
    }
}

void ComputerManager::saveHosts()
{
    Q_ASSERT(m_DelayedFlushThread != nullptr && m_DelayedFlushThread->isRunning());

    // Punt to a worker thread because QSettings on macOS can take ages (> 500 ms)
    // to persist our host list to disk (especially when a host has a bunch of apps).
    QMutexLocker locker(&m_DelayedFlushMutex);
    m_NeedsDelayedFlush = true;
    m_DelayedFlushCondition.wakeOne();
}

QHostAddress ComputerManager::getBestGlobalAddressV6(QVector<QHostAddress> &addresses)
{
    for (const QHostAddress& address : addresses) {
        if (address.protocol() == QAbstractSocket::IPv6Protocol) {
            if (address.isInSubnet(QHostAddress("fe80::"), 10)) {
                // Link-local
                continue;
            }

            if (address.isInSubnet(QHostAddress("fec0::"), 10)) {
                qInfo() << "Ignoring site-local address:" << address;
                continue;
            }

            if (address.isInSubnet(QHostAddress("fc00::"), 7)) {
                qInfo() << "Ignoring ULA:" << address;
                continue;
            }

            if (address.isInSubnet(QHostAddress("2002::"), 16)) {
                qInfo() << "Ignoring 6to4 address:" << address;
                continue;
            }

            if (address.isInSubnet(QHostAddress("2001::"), 32)) {
                qInfo() << "Ignoring Teredo address:" << address;
                continue;
            }

            return address;
        }
    }

    return QHostAddress();
}

void ComputerManager::startPolling()
{
    QWriteLocker lock(&m_Lock);

    if (++m_PollingRef > 1) {
        return;
    }

    if (m_Prefs->enableMdns) {
        // Start an MDNS query for GameStream hosts
        m_MdnsServer.reset(new QMdnsEngine::Server());
        m_MdnsBrowser = new QMdnsEngine::Browser(m_MdnsServer.data(), "_nvstream._tcp.local.");
        connect(m_MdnsBrowser, &QMdnsEngine::Browser::serviceAdded,
                this, [this](const QMdnsEngine::Service& service) {
            if (isShuttingDown()) {
                return;
            }
            qInfo() << "Discovered mDNS host:" << service.hostname();

            MdnsPendingComputer* pendingComputer = new MdnsPendingComputer(m_MdnsServer, service);
            connect(pendingComputer, &MdnsPendingComputer::resolvedHost,
                    this, &ComputerManager::handleMdnsServiceResolved);
            m_PendingResolution.append(pendingComputer);
        });
    }
    else {
        qWarning() << "mDNS is disabled by user preference";
    }

    // Start polling threads for each known host
    QMapIterator<QString, NvComputer*> i(m_KnownHosts);
    while (i.hasNext()) {
        i.next();
        startPollingComputer(i.value());
    }
}

// Must hold m_Lock for write
void ComputerManager::startPollingComputer(NvComputer* computer)
{
    if (m_PollingRef == 0) {
        return;
    }

    ComputerPollingEntry* pollingEntry;

    if (!m_PollEntries.contains(computer->uuid)) {
        pollingEntry = m_PollEntries[computer->uuid] = new ComputerPollingEntry();
    }
    else {
        pollingEntry = m_PollEntries[computer->uuid];
    }

    if (!pollingEntry->isActive()) {
        PcMonitorThread* thread = new PcMonitorThread(this, computer);
        connect(thread, &PcMonitorThread::computerStateChanged,
                this, &ComputerManager::handleComputerStateChanged);
        pollingEntry->setActiveThread(thread);
        thread->start();
    }
}

void ComputerManager::handleMdnsServiceResolved(MdnsPendingComputer* computer,
                                                QVector<QHostAddress>& addresses)
{
    if (isShuttingDown()) {
        m_PendingResolution.removeOne(computer);
        computer->deleteLater();
        return;
    }
    QHostAddress v6Global = getBestGlobalAddressV6(addresses);
    bool added = false;

    // Add the host using the IPv4 address
    for (const QHostAddress& address : addresses) {
        if (address.protocol() == QAbstractSocket::IPv4Protocol) {
            // NB: We don't just call addNewHost() here with v6Global because the IPv6
            // address may not be reachable (if the user hasn't installed the IPv6 helper yet
            // or if this host lacks outbound IPv6 capability). We want to add IPv6 even if
            // it's not currently reachable.
            addNewHost(NvAddress(address, computer->port()), true, NvAddress(v6Global, computer->port()));
            added = true;
            break;
        }
    }

    if (!added) {
        // If we get here, there wasn't an IPv4 address so we'll do it v6-only
        for (const QHostAddress& address : addresses) {
            if (address.protocol() == QAbstractSocket::IPv6Protocol) {
                // Use a link-local or site-local address for the "local address"
                if (address.isInSubnet(QHostAddress("fe80::"), 10) ||
                        address.isInSubnet(QHostAddress("fec0::"), 10) ||
                        address.isInSubnet(QHostAddress("fc00::"), 7)) {
                    addNewHost(NvAddress(address, computer->port()), true, NvAddress(v6Global, computer->port()));
                    break;
                }
            }
        }
    }

    m_PendingResolution.removeOne(computer);
    computer->deleteLater();
}

void ComputerManager::saveHost(NvComputer *computer)
{
    // If no serializable properties changed, don't bother saving hosts
    QMutexLocker lock(&m_DelayedFlushMutex);
    QReadLocker computerLock(&computer->lock);
    if (!m_LastSerializedHosts.value(computer->uuid).isEqualSerialized(*computer)) {
        // Queue a request for a delayed flush to QSettings outside of the lock
        computerLock.unlock();
        lock.unlock();
        saveHosts();
    }
}

void ComputerManager::handleComputerStateChanged(NvComputer* computer)
{
    if (!isKnownHost(computer)) {
        return;
    }
    emit computerStateChanged(computer);

    bool completed = false;
    int requestId = 0;
    {
        QWriteLocker lock(&computer->lock);
        if (computer->pendingQuit && computer->pendingQuitRequestId != 0 &&
                !computer->quitVerificationInFlight && computer->currentGameId == 0) {
            requestId = computer->pendingQuitRequestId;
            computer->pendingQuit = false;
            computer->pendingQuitRequestId = 0;
            computer->pendingQuitDispatchCommitted = false;
            completed = true;
        }
    }
    if (completed) {
        emit quitAppCompleted(requestId, QVariant());
    }

    // Save updates to this host
    saveHost(computer);

    if (completed) {
        maybeDeleteDeferredHost(computer);
    }
}

void ComputerManager::handleQuitAppSucceeded(int requestId, NvComputer* computer)
{
    if (!isKnownHost(computer)) {
        return;
    }
    bool reportSuccess = false;
    bool reportSuperseded = false;
    bool stale = false;
    {
        QWriteLocker lock(&computer->lock);
        if (!computer->pendingQuit || computer->pendingQuitRequestId != requestId) {
            // A newer request superseded this worker; it was already settled.
            stale = true;
        }
        else {
            computer->quitVerificationInFlight = false;
            computer->pendingQuit = false;
            computer->pendingQuitRequestId = 0;
            computer->pendingQuitDispatchCommitted = false;
            if (computer->currentGameId == 0) {
                reportSuccess = true;
            }
            else {
                reportSuperseded = true;
            }
        }
    }
    if (stale) {
        maybeDeleteDeferredHost(computer);
        return;
    }

    // Emit state updates first, then exactly one terminal quit result.
    handleComputerStateChanged(computer);

    if (reportSuccess) {
        emit quitAppCompleted(requestId, QVariant());
    }
    else if (reportSuperseded) {
        emit quitAppCompleted(requestId, QVariant(tr("The running application changed before it could be quit. Please try again.")));
    }
    maybeDeleteDeferredHost(computer);
}

void ComputerManager::handleQuitAppFailed(int requestId, NvComputer* computer, QString error)
{
    if (!isKnownHost(computer)) {
        return;
    }
    bool reportFailure = false;
    bool stale = false;
    {
        QWriteLocker lock(&computer->lock);
        if (!computer->pendingQuit || computer->pendingQuitRequestId != requestId) {
            // A newer request superseded this worker; it was already settled.
            stale = true;
        }
        else {
            computer->pendingQuit = false;
            computer->pendingQuitRequestId = 0;
            computer->pendingQuitDispatchCommitted = false;
            computer->quitVerificationInFlight = false;
            reportFailure = true;
        }
    }
    if (stale) {
        maybeDeleteDeferredHost(computer);
        return;
    }
    if (reportFailure) {
        emit quitAppCompleted(requestId, QVariant(error));
    }
    maybeDeleteDeferredHost(computer);
}

void ComputerManager::handleQuitTaskFinished(NvComputer* computer)
{
    if (!isKnownHost(computer)) {
        return;
    }
    {
        QWriteLocker lock(&computer->lock);
        if (computer->activeQuitTasks > 0) {
            --computer->activeQuitTasks;
        }
    }
    maybeDeleteDeferredHost(computer);
}

bool ComputerManager::isKnownHost(NvComputer* computer)
{
    QReadLocker lock(&m_Lock);
    for (NvComputer* host : m_KnownHosts) {
        if (host == computer) {
            return true;
        }
    }
    return false;
}

HiddenPresentationState ComputerManager::getHiddenPresentationState(const QString& hostUuid)
{
    QMutexLocker lock(&m_HiddenPresentationMutex);
    return m_HiddenPresentationStates.value(hostUuid);
}

void ComputerManager::setHiddenPresentationState(const QString& hostUuid,
                                                 const HiddenPresentationState& state)
{
    bool changed = false;
    {
        QMutexLocker lock(&m_HiddenPresentationMutex);
        const HiddenPresentationState existing =
                m_HiddenPresentationStates.value(hostUuid);
        changed = existing.verifiedHiddenApps != state.verifiedHiddenApps ||
                existing.catalogUuidCounts != state.catalogUuidCounts ||
                existing.catalogIdNameCounts != state.catalogIdNameCounts;
        m_HiddenPresentationStates.insert(hostUuid, state);
    }
    if (changed) {
        // A history-only change may not alter NvComputer's serialized state,
        // so request a flush on the owning thread without taking the host lock
        // here (callers also publish while holding computer locks).
        QMetaObject::invokeMethod(this, [this]() {
            if (m_DelayedFlushThread != nullptr && m_DelayedFlushThread->isRunning()) {
                saveHosts();
            }
        }, Qt::QueuedConnection);
    }
}

void ComputerManager::publishHiddenPresentationStateForHost(NvComputer* computer)
{
    // Capture and publish under the host lock so stale GUI snapshots cannot
    // overwrite newer poller history or interleave with Hidden edits.
    QReadLocker lock(&computer->lock);
    publishHiddenPresentationStateForLockedHost(computer);
}

void ComputerManager::publishHiddenPresentationStateForLockedHost(NvComputer* computer)
{
    // Caller must already hold computer->lock (read or write). Do not acquire
    // the host lock again here; preserve computer lock -> history mutex order.
    if (!computer->appListComplete || computer->deleteRequested) {
        return;
    }
    setHiddenPresentationState(computer->uuid,
                               buildHiddenPresentationState(computer->appList));
}

void ComputerManager::saveHiddenPresentationStates(QSettings& settings,
                                                   const QString& arrayName)
{
    // Caller holds m_Lock for read so the host set is stable; this also keeps
    // the existing m_Lock -> m_HiddenPresentationMutex lock ordering.
    QMutexLocker hiddenLock(&m_HiddenPresentationMutex);
    settings.remove(arrayName);
    settings.beginWriteArray(arrayName);
    int index = 0;
    for (auto it = m_KnownHosts.constBegin(); it != m_KnownHosts.constEnd(); ++it) {
        const HiddenPresentationState state = m_HiddenPresentationStates.value(it.key());
        settings.setArrayIndex(index++);
        settings.setValue("uuid", it.key());

        settings.beginWriteArray("hiddenapps");
        for (int i = 0; i < state.verifiedHiddenApps.size(); i++) {
            settings.setArrayIndex(i);
            state.verifiedHiddenApps.at(i).serialize(settings);
        }
        settings.endArray();

        settings.beginWriteArray("uuidcounts");
        int countIndex = 0;
        for (auto countIt = state.catalogUuidCounts.constBegin();
             countIt != state.catalogUuidCounts.constEnd(); ++countIt) {
            settings.setArrayIndex(countIndex++);
            settings.setValue("key", countIt.key());
            settings.setValue("count", countIt.value());
        }
        settings.endArray();

        settings.beginWriteArray("idnamecounts");
        countIndex = 0;
        for (auto countIt = state.catalogIdNameCounts.constBegin();
             countIt != state.catalogIdNameCounts.constEnd(); ++countIt) {
            settings.setArrayIndex(countIndex++);
            settings.setValue("key", countIt.key());
            settings.setValue("count", countIt.value());
        }
        settings.endArray();
    }
    settings.endArray();
}

QVector<NvComputer*> ComputerManager::getComputers()
{
    QReadLocker lock(&m_Lock);

    // Return a sorted live host list, hiding hosts retained only for
    // in-flight quit/deletion workers.
    QVector<NvComputer*> hosts;
    for (NvComputer* host : m_KnownHosts) {
        QReadLocker hostLock(&host->lock);
        if (host->deleteRequested || host->deleteScheduled) {
            continue;
        }
        hosts.append(host);
    }
    std::stable_sort(hosts.begin(), hosts.end(), [](const NvComputer* host1, const NvComputer* host2) {
        return host1->name.toLower() < host2->name.toLower();
    });
    return hosts;
}

bool ComputerManager::isAppListAdmissible(const QVector<NvApp>& appList, const QString& apolloVersion)
{
    if (appList.isEmpty()) {
        return false;
    }
    return !apolloVersion.isEmpty() || !hasDuplicateNonzeroAppIds(appList);
}

bool ComputerManager::isAppUniquelyAddressable(const QVector<NvApp>& appList, int index)
{
    if (index < 0 || index >= appList.size()) {
        return false;
    }

    const NvApp& selected = appList.at(index);
    if (selected.id == 0) {
        return false;
    }

    int idMatches = 0;
    int uuidMatches = 0;
    for (const NvApp& app : appList) {
        if (app.id != selected.id) {
            continue;
        }
        idMatches++;
        if (!selected.uuid.isEmpty() && app.uuid == selected.uuid) {
            uuidMatches++;
        }
    }

    if (idMatches <= 1) {
        return true;
    }
    if (selected.uuid.isEmpty()) {
        return false;
    }
    return uuidMatches == 1;
}

class DeferredHostDeletionTask : public QRunnable
{
public:
    DeferredHostDeletionTask(ComputerManager* cm, NvComputer* computer)
        : m_Computer(computer),
          m_ComputerManager(cm) {}

    void run()
    {
        ComputerPollingEntry* pollingEntry;

        // Only do the minimum amount of work while holding the writer lock.
        // We must release it before calling saveHosts().
        {
            QWriteLocker lock(&m_ComputerManager->m_Lock);

            pollingEntry = m_ComputerManager->m_PollEntries.take(m_Computer->uuid);

            m_ComputerManager->m_KnownHosts.remove(m_Computer->uuid);
            {
                QMutexLocker hiddenLock(&m_ComputerManager->m_HiddenPresentationMutex);
                m_ComputerManager->m_HiddenPresentationStates.remove(m_Computer->uuid);
            }
        }

        // Persist the new host list with this computer deleted
        m_ComputerManager->saveHosts();

        // Delete the polling entry first. This will stop all polling threads too.
        delete pollingEntry;

        // Delete cached box art
        BoxArtManager::deleteBoxArt(m_Computer);

        // Finally, delete the computer itself. This must be done
        // last because the polling thread might be using it.
        delete m_Computer;
    }

private:
    NvComputer* m_Computer;
    ComputerManager* m_ComputerManager;
};

bool ComputerManager::beginCatalogFetch(NvComputer* computer)
{
    QWriteLocker lock(&computer->lock);
    if (computer->deleteRequested || computer->deleteScheduled) {
        return false;
    }
    ++computer->activeCatalogFetches;
    return true;
}

void ComputerManager::endCatalogFetch(NvComputer* computer)
{
    bool checkDeferredDeletion = false;
    {
        QWriteLocker lock(&computer->lock);
        if (computer->activeCatalogFetches > 0) {
            --computer->activeCatalogFetches;
            checkDeferredDeletion = computer->activeCatalogFetches == 0;
        }
    }
    if (checkDeferredDeletion) {
        maybeDeleteDeferredHost(computer);
    }
}

void ComputerManager::maybeDeleteDeferredHost(NvComputer* computer)
{
    if (!isKnownHost(computer)) {
        return;
    }

    bool shouldSchedule = false;
    {
        QWriteLocker lock(&computer->lock);
        if (computer->deleteRequested && !computer->deleteScheduled &&
                computer->activeQuitTasks == 0 &&
                computer->activeCatalogFetches == 0 &&
                !computer->pendingQuit &&
                !computer->quitVerificationInFlight &&
                computer->pendingQuitRequestId == 0) {
            computer->deleteScheduled = true;
            shouldSchedule = true;
        }
    }
    if (shouldSchedule) {
        QThreadPool::globalInstance()->start(new DeferredHostDeletionTask(this, computer));
    }
}

void ComputerManager::deleteHost(NvComputer* computer)
{
    bool shouldSchedule = false;
    {
        QWriteLocker lock(&computer->lock);
        computer->deleteRequested = true;
        if (!computer->deleteScheduled &&
                computer->activeQuitTasks == 0 &&
                computer->activeCatalogFetches == 0 &&
                !computer->pendingQuit &&
                !computer->quitVerificationInFlight &&
                computer->pendingQuitRequestId == 0) {
            computer->deleteScheduled = true;
            shouldSchedule = true;
        }
    }

    if (shouldSchedule) {
        // Punt to a worker thread to avoid stalling the
        // UI while waiting for the polling thread to die
        QThreadPool::globalInstance()->start(new DeferredHostDeletionTask(this, computer));
    }
}

void ComputerManager::renameHost(NvComputer* computer, QString name)
{
    {
        QWriteLocker lock(&computer->lock);

        computer->name = name;
        computer->hasCustomName = true;
    }

    // Notify the UI of the state change
    handleComputerStateChanged(computer);
}

void ComputerManager::clientSideAttributeUpdated(NvComputer* computer)
{
    // Notify the UI of the state change
    handleComputerStateChanged(computer);
}

void ComputerManager::handleAboutToQuit()
{
    QReadLocker lock(&m_Lock);

    // Interrupt polling threads immediately, so they
    // avoid making additional requests while quitting
    for (ComputerPollingEntry* entry : m_PollEntries) {
        entry->interrupt();
    }
}

class PendingPairingTask : public QObject, public QRunnable
{
    Q_OBJECT

public:
    PendingPairingTask(ComputerManager* computerManager, NvComputer* computer, QString pin)
        : m_ComputerManager(computerManager),
          m_Computer(computer),
          m_Pin(pin)
    {
        connect(this, &PendingPairingTask::pairingCompleted,
                computerManager, &ComputerManager::pairingCompleted);
    }

signals:
    void pairingCompleted(NvComputer* computer, QString error);

private:
    void run()
    {
        if (ComputerManager::isShuttingDown()) {
            emit pairingCompleted(m_Computer, tr("Pairing cancelled because the application is shutting down."));
            return;
        }

        NvPairingManager pairingManager(m_Computer);

        try {
           NvPairingManager::PairState result = pairingManager.pair(m_Computer->appVersion, m_Pin, m_Computer->serverCert);
           switch (result)
           {
           case NvPairingManager::PairState::PIN_WRONG:
               emit pairingCompleted(m_Computer, tr("The PIN from the PC didn't match. Please try again."));
               break;
           case NvPairingManager::PairState::FAILED:
               if (m_Computer->currentGameId != 0) {
                   emit pairingCompleted(m_Computer, tr("You cannot pair while a previous session is still running on the host PC. Quit any running games or reboot the host PC, then try pairing again."));
               }
               else {
                   emit pairingCompleted(m_Computer, tr("Pairing failed. Please try again."));
               }
               break;
           case NvPairingManager::PairState::ALREADY_IN_PROGRESS:
               emit pairingCompleted(m_Computer, tr("Another pairing attempt is already in progress."));
               break;
           case NvPairingManager::PairState::PAIRED:
               // Lock the computer manager to update the computer's state atomically
               {
                   QWriteLocker lock(&m_ComputerManager->m_Lock);
                   m_Computer->pairState = NvComputer::PS_PAIRED;
               }

               // Persist the newly pinned server certificate for this host
               m_ComputerManager->saveHost(m_Computer);

               emit pairingCompleted(m_Computer, nullptr);
               break;
           }
        } catch (const GfeHttpResponseException& e) {
            emit pairingCompleted(m_Computer, tr("GeForce Experience returned error: %1").arg(e.toQString()));
        } catch (const QtNetworkReplyException& e) {
            emit pairingCompleted(m_Computer, e.toQString());
        }
    }

    ComputerManager* m_ComputerManager;
    NvComputer* m_Computer;
    QString m_Pin;
};

void ComputerManager::pairHost(NvComputer* computer, QString pin)
{
    // Punt to a worker thread to avoid stalling the
    // UI while waiting for pairing to complete
    PendingPairingTask* pairing = new PendingPairingTask(this, computer, pin);
    QThreadPool::globalInstance()->start(pairing);
}

class PendingOTPPairingTask : public QObject, public QRunnable
{
    Q_OBJECT

public:
    PendingOTPPairingTask(ComputerManager* computerManager, NvComputer* computer, QString pin, QString passphrase)
        : m_ComputerManager(computerManager),
          m_Computer(computer),
          m_Pin(pin),
          m_Passphrase(passphrase)
    {
        connect(this, &PendingOTPPairingTask::pairingCompleted,
                computerManager, &ComputerManager::pairingCompleted);
    }

signals:
    void pairingCompleted(NvComputer* computer, QString error);

private:
    // Helper functions for crypto operations
    QByteArray encryptAES(const QByteArray& plaintext, const QByteArray& key) {
        EVP_CIPHER_CTX* cipher = EVP_CIPHER_CTX_new();
        if (!cipher) {
            qCritical() << "Failed to create AES cipher context";
            return QByteArray();
        }
        
        QByteArray ciphertext(plaintext.size(), 0);
        int ciphertextLen;
        
        EVP_EncryptInit(cipher, EVP_aes_128_ecb(), reinterpret_cast<const unsigned char*>(key.data()), NULL);
        EVP_CIPHER_CTX_set_padding(cipher, 0);
        
        EVP_EncryptUpdate(cipher,
                          reinterpret_cast<unsigned char*>(ciphertext.data()),
                          &ciphertextLen,
                          reinterpret_cast<const unsigned char*>(plaintext.data()),
                          plaintext.length());
        
        if (ciphertextLen != ciphertext.length()) {
            qCritical() << "AES encryption length mismatch";
            EVP_CIPHER_CTX_free(cipher);
            return QByteArray();
        }
        
        EVP_CIPHER_CTX_free(cipher);
        return ciphertext;
    }
    
    QByteArray decryptAES(const QByteArray& ciphertext, const QByteArray& key) {
        EVP_CIPHER_CTX* cipher = EVP_CIPHER_CTX_new();
        if (!cipher) {
            qCritical() << "Failed to create AES cipher context";
            return QByteArray();
        }
        
        QByteArray plaintext(ciphertext.size(), 0);
        int plaintextLen;
        
        EVP_DecryptInit(cipher, EVP_aes_128_ecb(), reinterpret_cast<const unsigned char*>(key.data()), NULL);
        EVP_CIPHER_CTX_set_padding(cipher, 0);
        
        EVP_DecryptUpdate(cipher,
                          reinterpret_cast<unsigned char*>(plaintext.data()),
                          &plaintextLen,
                          reinterpret_cast<const unsigned char*>(ciphertext.data()),
                          ciphertext.length());
        
        if (plaintextLen != plaintext.length()) {
qCritical() << "AES decryption length mismatch";
            EVP_CIPHER_CTX_free(cipher);
            return QByteArray();
        }
        
        EVP_CIPHER_CTX_free(cipher);
        return plaintext;
    }
    
    QByteArray signMessage(const QByteArray& message) {
        // Load private key from PEM format
        QByteArray privateKeyData = IdentityManager::get()->getPrivateKey();
        if (privateKeyData.isEmpty()) {
            qCritical() << "Private key is empty";
            return QByteArray();
        }
        
        BIO* bio = BIO_new_mem_buf(privateKeyData.data(), static_cast<int>(privateKeyData.size()));
        if (!bio) {
qCritical() << "Failed to create BIO for private key";
            return QByteArray();
        }
        
        EVP_PKEY* privateKey = PEM_read_bio_PrivateKey(bio, NULL, NULL, NULL);
        BIO_free(bio);
        
        if (!privateKey) {
qCritical() << "Failed to load private key from PEM";
            return QByteArray();
        }
        
        EVP_MD_CTX* ctx = EVP_MD_CTX_create();
        if (!ctx) {
            qCritical() << "Failed to create signing context";
            EVP_PKEY_free(privateKey);
            return QByteArray();
        }
        
        if (EVP_DigestSignInit(ctx, NULL, EVP_sha256(), NULL, privateKey) != 1) {
qCritical() << "Failed to initialize signing";
            EVP_MD_CTX_destroy(ctx);
            EVP_PKEY_free(privateKey);
            return QByteArray();
        }
        
        if (EVP_DigestSignUpdate(ctx, message.data(), message.length()) != 1) {
qCritical() << "Failed to update signing";
            EVP_MD_CTX_destroy(ctx);
            EVP_PKEY_free(privateKey);
            return QByteArray();
        }
        
        size_t signatureLength = 0;
        if (EVP_DigestSignFinal(ctx, NULL, &signatureLength) != 1) {
            qCritical() << "Failed to get signature length";
            EVP_MD_CTX_destroy(ctx);
            EVP_PKEY_free(privateKey);
            return QByteArray();
        }
        
        QByteArray signature((int)signatureLength, 0);
        if (EVP_DigestSignFinal(ctx, reinterpret_cast<unsigned char*>(signature.data()), &signatureLength) != 1) {
qCritical() << "Failed to sign message";
            EVP_MD_CTX_destroy(ctx);
            EVP_PKEY_free(privateKey);
            return QByteArray();
        }
        
        EVP_MD_CTX_destroy(ctx);
        EVP_PKEY_free(privateKey);
        
        signature.resize((int)signatureLength);
        return signature;
    }
    
    QByteArray getSignatureFromPemCert(const QByteArray& certificate) {
        if (certificate.isEmpty()) {
            return QByteArray();
        }

#if (OPENSSL_VERSION_NUMBER < 0x10100000L)
        BIO* bio = BIO_new_mem_buf(const_cast<char*>(certificate.data()), static_cast<int>(certificate.size()));
#else
        BIO* bio = BIO_new_mem_buf(certificate.data(), static_cast<int>(certificate.size()));
#endif
        if (!bio) {
            qCritical() << "Failed to create BIO for certificate";
            return QByteArray();
        }

        X509* cert = PEM_read_bio_X509(bio, nullptr, nullptr, nullptr);
        BIO_free_all(bio);
        if (!cert) {
            qWarning() << "Failed to parse server certificate";
            return QByteArray();
        }

        const ASN1_BIT_STRING* asnSignature = nullptr;
        X509_get0_signature(&asnSignature, nullptr, cert);

        QByteArray signature;
        if (asnSignature) {
            const unsigned char* signatureData = ASN1_STRING_get0_data(asnSignature);
            int signatureLength = asn1StringLength(asnSignature);
            if (signatureData && signatureLength > 0) {
                signature = QByteArray(reinterpret_cast<const char*>(signatureData), signatureLength);
            }
        }

        X509_free(cert);
        return signature;
    }

    bool verifySignature(const QByteArray& data, const QByteArray& signature, const QByteArray& serverCertificate) {
        if (data.isEmpty() || signature.isEmpty() || serverCertificate.isEmpty()) {
            return false;
        }

#if (OPENSSL_VERSION_NUMBER < 0x10100000L)
        BIO* bio = BIO_new_mem_buf(const_cast<char*>(serverCertificate.data()), static_cast<int>(serverCertificate.size()));
#else
        BIO* bio = BIO_new_mem_buf(serverCertificate.data(), static_cast<int>(serverCertificate.size()));
#endif
        if (!bio) {
            qCritical() << "Failed to create BIO for certificate";
            return false;
        }

        X509* cert = PEM_read_bio_X509(bio, nullptr, nullptr, nullptr);
        BIO_free_all(bio);
        if (!cert) {
            qWarning() << "Failed to parse server certificate";
            return false;
        }

        EVP_PKEY* pubKey = X509_get_pubkey(cert);
        if (!pubKey) {
            qWarning() << "Failed to extract server public key";
            X509_free(cert);
            return false;
        }

        EVP_MD_CTX* mdctx = EVP_MD_CTX_create();
        if (!mdctx) {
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

        EVP_MD_CTX_destroy(mdctx);
        EVP_PKEY_free(pubKey);
        X509_free(cert);
        return verified;
    }

    // Perform the complete pairing handshake after OTP authentication, matching Android client behavior
    bool performFullPairingHandshake(NvHTTP& http, const QString& saltStr, const QString& otpHash, const QString& pin, const QByteArray& serverCertPem)
    {
        Q_UNUSED(otpHash);
        qDebug() << "PendingOTPPairingTask: Starting full pairing handshake";
        
        try {
            // Generate AES key from salt + PIN like Android does
            QByteArray saltBytes = QByteArray::fromHex(saltStr.toUtf8());
            QByteArray pinBytes = pin.toUtf8();
            QByteArray saltedPin = saltBytes + pinBytes;
            
            QCryptographicHash keyHasher(QCryptographicHash::Sha256);
            keyHasher.addData(saltedPin);
            QByteArray aesKey = keyHasher.result().left(16); // Take first 16 bytes for AES-128
            
qDebug() << "PendingOTPPairingTask: Generated AES key from salt+PIN";
            
            // Step 1: Generate random challenge and encrypt it with AES key
            QByteArray randomChallenge(16, 0);
            for (int i = 0; i < 16; i++) {
                randomChallenge[i] = QRandomGenerator::system()->bounded(256);
            }
            
            // Encrypt the challenge with AES-128-ECB (matches Android's encryptAes)
            QByteArray encryptedChallenge = encryptAES(randomChallenge, aesKey);
            
            qDebug() << "PendingOTPPairingTask: Sending encrypted client challenge";
            QString challengeParams = QString("clientchallenge=%1").arg(QString(encryptedChallenge.toHex().toUpper()));
            QString challengeResp = http.openConnectionToString(
                http.m_BaseUrlHttp,
                "pair",
                challengeParams + "&updateState=1",
                5000,
                NvHTTP::NVLL_NONE
            );
            
            if (!challengeResp.contains("<paired>1</paired>")) {
                qDebug() << "PendingOTPPairingTask: Client challenge failed";
                return false;
            }
            
            // Extract encrypted challenge response from server
            QRegularExpression challengeResponseRegex(R"(<challengeresponse>([A-Fa-f0-9]+)</challengeresponse>)");
            QRegularExpressionMatch challengeResponseMatch = challengeResponseRegex.match(challengeResp);
            if (!challengeResponseMatch.hasMatch()) {
                qDebug() << "PendingOTPPairingTask: No challenge response found";
                return false;
            }
            QString encChallengeResponseHex = challengeResponseMatch.captured(1);
            QByteArray encChallengeResponse = QByteArray::fromHex(encChallengeResponseHex.toUtf8());
            if (encChallengeResponse.isEmpty() || (encChallengeResponse.size() % 16) != 0) {
                qDebug() << "PendingOTPPairingTask: Invalid encrypted challenge response length";
                return false;
            }
            
            // Decrypt the challenge response and verify it (matches Android client behavior)
            QByteArray challengeResponseData = decryptAES(encChallengeResponse, aesKey);
            if (challengeResponseData.size() < 32 + 16) {
                qDebug() << "PendingOTPPairingTask: Invalid challenge response length";
                return false;
            }
            
            // Step 2: Send server challenge response
            // Generate a 16-byte random client secret like Android does
            QByteArray clientSecret(16, 0);
            for (int i = 0; i < 16; i++) {
                clientSecret[i] = QRandomGenerator::system()->bounded(256);
            }
            
            // Create challenge response hash following the Android implementation
            // Extract server response parts (hash + challenge from server)
            QByteArray serverResponse(challengeResponseData.constData(), 32); // First 32 bytes are server hash
            QByteArray serverChallenge = challengeResponseData.mid(32, 16); // Next 16 bytes are server challenge
            
            // Get our client certificate signature for the challenge response
            QByteArray clientCert = IdentityManager::get()->getCertificate();
            QSslCertificate cert(clientCert);
            QByteArray clientCertDer = cert.toDer();
            const unsigned char* p = (const unsigned char*)clientCertDer.constData();
            X509* x509 = d2i_X509(NULL, &p, clientCertDer.length());
            if (!x509) {
                qWarning() << "PendingOTPPairingTask: Failed to parse client certificate";
                return false;
            }

            const ASN1_BIT_STRING* signature_asn1;
            const X509_ALGOR* sig_alg;
            X509_get0_signature(&signature_asn1, &sig_alg, x509);

            QByteArray certSignature;
            if (signature_asn1) {
                const unsigned char* signatureData = ASN1_STRING_get0_data(signature_asn1);
                int signatureLength = asn1StringLength(signature_asn1);
                if (signatureData && signatureLength > 0) {
                    certSignature = QByteArray(reinterpret_cast<const char*>(signatureData), signatureLength);
                }
            }
            X509_free(x509);
            if (certSignature.isEmpty()) {
                qWarning() << "PendingOTPPairingTask: Failed to read client certificate signature";
                return false;
            }
            
            // Build challenge response: serverChallenge + certSignature + clientSecret
            QByteArray challengeResponse;
            challengeResponse.append(serverChallenge);
            challengeResponse.append(certSignature);
            challengeResponse.append(clientSecret);
            
            QByteArray challengeRespHash = QCryptographicHash::hash(challengeResponse, QCryptographicHash::Sha256);
            challengeRespHash.resize(32); // Pad to 32 bytes like NvPairingManager
            
            // Encrypt the challenge response hash with AES
            QByteArray encryptedChallengeResp = encryptAES(challengeRespHash, aesKey);
            
            QString serverRespParams = QString("serverchallengeresp=%1").arg(QString(encryptedChallengeResp.toHex().toUpper()));
            QString serverResp = http.openConnectionToString(
                http.m_BaseUrlHttp,
                "pair",
                serverRespParams + "&updateState=1",
                5000,
                NvHTTP::NVLL_NONE
            );
            
            if (!serverResp.contains("<paired>1</paired>")) {
                qDebug() << "PendingOTPPairingTask: Server challenge response failed";
                return false;
            }

            // Verify the server challenge response and pairing secret exactly like
            // NvPairingManager::pair() does.
            QByteArray pairingSecret = NvHTTP::getXmlStringFromHex(serverResp, "pairingsecret");
            if (pairingSecret.size() <= 16) {
                qWarning() << "PendingOTPPairingTask: Invalid or missing server pairing secret";
                return false;
            }
            QByteArray serverSecret = pairingSecret.left(16);
            QByteArray serverSignature = pairingSecret.mid(16);
            if (!verifySignature(serverSecret, serverSignature, serverCertPem)) {
                qWarning() << "PendingOTPPairingTask: Server pairing secret signature verification failed";
                return false;
            }

            QByteArray serverCertSignature = getSignatureFromPemCert(serverCertPem);
            if (serverCertSignature.isEmpty()) {
                qWarning() << "PendingOTPPairingTask: Failed to read server certificate signature";
                return false;
            }

            QByteArray expectedResponseData;
            expectedResponseData.append(randomChallenge);
            expectedResponseData.append(serverCertSignature);
            expectedResponseData.append(serverSecret);
            if (QCryptographicHash::hash(expectedResponseData, QCryptographicHash::Sha256) != serverResponse) {
                qWarning() << "PendingOTPPairingTask: Server challenge response hash mismatch (incorrect PIN?)";
                return false;
            }
            
            // Step 3: Send client pairing secret with proper RSA signature
            qDebug() << "PendingOTPPairingTask: Sending client pairing secret";
            
            // Sign the client secret using proper RSA-SHA256 signature
            QByteArray signature = signMessage(clientSecret);
            if (signature.isEmpty()) {
                qDebug() << "PendingOTPPairingTask: Failed to sign client secret";
                return false;
            }
            
            // Create the client pairing secret exactly like NvPairingManager: clientSecret + signature
            QByteArray clientPairingSecret = clientSecret + signature;
            
            QString pairingSecretParams = QString("clientpairingsecret=%1").arg(QString(clientPairingSecret.toHex().toUpper()));
            QString secretResp = http.openConnectionToString(
                http.m_BaseUrlHttp,
                "pair",
                pairingSecretParams + "&updateState=1",
                5000,
                NvHTTP::NVLL_NONE
            );
            
            if (!secretResp.contains("<paired>1</paired>")) {
                qDebug() << "PendingOTPPairingTask: Client pairing secret failed";
                return false;
            }
            
            // Step 4: Final pairing challenge - use HTTPS like Android client does
            qDebug() << "PendingOTPPairingTask: Performing final pairing challenge";
            QString finalChallengeParams = QString("phrase=pairchallenge");
            QString finalResp = http.openConnectionToString(
                http.m_BaseUrlHttps,
                "pair",
                finalChallengeParams + "&updateState=1",
                5000
            );
            
            if (finalResp.contains("<paired>1</paired>")) {
                qDebug() << "PendingOTPPairingTask: Full pairing handshake completed successfully";
                return true;
            } else {
                qDebug() << "PendingOTPPairingTask: Final pairing challenge failed:" << finalResp;
                return false;
            }
            
        } catch (const GfeHttpResponseException& e) {
            qDebug() << "PendingOTPPairingTask: Pairing handshake HTTP error:" << e.getStatusMessage();
            return false;
        } catch (const QtNetworkReplyException& e) {
            qDebug() << "PendingOTPPairingTask: Pairing handshake network error:" << e.getErrorText();
            return false;
        } catch (const std::exception& e) {
            qDebug() << "PendingOTPPairingTask: Pairing handshake error:" << e.what();
            return false;
        }
    }
    
    void run()
    {
        qDebug() << "PendingOTPPairingTask: Starting OTP pairing task for" << m_Computer->name;
        
        try {
            // Create NvHTTP instance for this computer
            NvHTTP http(m_Computer);
            
            qDebug() << "PendingOTPPairingTask: Starting Apollo OTP pairing";
            
            // Generate a 16-byte salt
            QByteArray saltBytes(16, 0);
            for (int i = 0; i < 16; i++) {
                saltBytes[i] = QRandomGenerator::system()->bounded(256);
            }
            QString saltStr = saltBytes.toHex();
            
            // Generate the OTP hash
            QString plainText = m_Pin + saltStr + m_Passphrase;
            QCryptographicHash hash(QCryptographicHash::Sha256);
            hash.addData(plainText.toUtf8());
            QString otpHash = hash.result().toHex().toUpper();
            
            // Build the pairing parameters - use consistent device name
            QString deviceName = QSysInfo::machineHostName();
            if (deviceName.isEmpty()) {
                deviceName = "Artemis";
            }
            QString pairingParams = QString("devicename=%1&updateState=1&phrase=getservercert&salt=%2&clientcert=%3&otpauth=%4")
                .arg(deviceName)
                .arg(saltStr)
                .arg(QString(IdentityManager::get()->getCertificate().toHex()))
                .arg(otpHash);
            
            qDebug() << "PendingOTPPairingTask: Sending OTP pairing request";
            
            QString pairingRequest = http.openConnectionToString(
                http.m_BaseUrlHttp,
                "pair",
                pairingParams,
                5000,
                NvHTTP::NVLL_NONE
            );
            
            qDebug() << "PendingOTPPairingTask: Received response:" << pairingRequest;
            
            // Parse the response
            if (pairingRequest.isEmpty()) {
                qDebug() << "PendingOTPPairingTask: OTP pairing failed - no response";
                emit pairingCompleted(m_Computer, "No response from Apollo server. Please check the server is running and OTP is active.");
                return;
            }
            
            // Check for specific error cases
            if (pairingRequest.contains("status_message=\"OTP auth not available.\"")) {
                qDebug() << "PendingOTPPairingTask: OTP pairing failed - OTP not available";
                emit pairingCompleted(m_Computer, "OTP is not available or has expired. Please generate a new OTP on the Apollo server.");
                return;
            }
            
            // Check if pairing was successful
            if (pairingRequest.contains("<root status_code=\"200\">") && pairingRequest.contains("<paired>1</paired>")) {
                qDebug() << "PendingOTPPairingTask: OTP pairing successful, extracting server certificate";
                
                // Extract the server certificate from the response
                QRegularExpression certRegex(R"(<plaincert>([A-Fa-f0-9]+)</plaincert>)");
                QRegularExpressionMatch certMatch = certRegex.match(pairingRequest);
                
                if (certMatch.hasMatch()) {
                    QString serverCertHex = certMatch.captured(1);
                    QByteArray serverCertBytes = QByteArray::fromHex(serverCertHex.toUtf8());
                    QSslCertificate serverCert(serverCertBytes);
                    
                    if (!serverCert.isNull()) {
                        // Pin the candidate certificate only in this request's NvHTTP
                        // instance until the full handshake verifies it. m_Computer's
                        // existing trust state must stay untouched on failure.
                        http.setServerCert(serverCert);
                        
                        qDebug() << "PendingOTPPairingTask: Server certificate obtained, preparing for full handshake";
                        
                        qDebug() << "PendingOTPPairingTask: Server certificate obtained, performing full pairing handshake";
                        
                        // Complete the full pairing process like Android client does
                        if (performFullPairingHandshake(http, saltStr, otpHash, m_Pin, serverCertBytes)) {
                            // Lock the computer manager to update the computer's state atomically
                            QWriteLocker lock(&m_ComputerManager->m_Lock);

                            // Update the computer object with the new cert and paired state
                            m_Computer->serverCert = serverCert;
                            m_Computer->pairState = NvComputer::PS_PAIRED;

                            // Unlock before notifying and saving
                            lock.unlock();

                            qDebug() << "PendingOTPPairingTask: Full pairing handshake successful, saving host";
                            
                            // Persist the newly paired computer
                            m_ComputerManager->saveHost(m_Computer);
                            
                            qDebug() << "PendingOTPPairingTask: Computer saved, notifying UI";
                            
                            // Notify the UI that the computer state has changed
                            m_ComputerManager->handleComputerStateChanged(m_Computer);
                            
                            qDebug() << "PendingOTPPairingTask: Emitting pairingCompleted signal with success";
                            
                            emit pairingCompleted(m_Computer, QString());
                            return;
                        } else {
                            qDebug() << "PendingOTPPairingTask: Full pairing handshake failed";
                            emit pairingCompleted(m_Computer, "Apollo pairing handshake failed");
                            return;
                        }
                    } else {
                        qDebug() << "PendingOTPPairingTask: Invalid server certificate received";
                        emit pairingCompleted(m_Computer, "Invalid server certificate received from Apollo server");
                        return;
                    }
                } else {
                    qDebug() << "PendingOTPPairingTask: No server certificate found in response";
                    emit pairingCompleted(m_Computer, "Server certificate not found in Apollo response");
                    return;
                }
            } else {
                qDebug() << "PendingOTPPairingTask: OTP pairing failed with response:" << pairingRequest;
                emit pairingCompleted(m_Computer, "Apollo OTP pairing failed: " + pairingRequest);
                return;
            }
            
        } catch (const GfeHttpResponseException& e) {
            QString errorMsg = QString("Apollo OTP pairing failed: %1 (Code: %2)")
                                .arg(e.getStatusMessage())
                                .arg(e.getStatusCode());
            qDebug() << "PendingOTPPairingTask: HTTP error:" << errorMsg;
            emit pairingCompleted(m_Computer, errorMsg);
        } catch (const QtNetworkReplyException& e) {
            QString errorMsg = QString("Apollo OTP pairing network error: %1")
                                .arg(e.getErrorText());
            qDebug() << "PendingOTPPairingTask: Network error:" << errorMsg;
            emit pairingCompleted(m_Computer, errorMsg);
        } catch (const std::exception& e) {
            QString errorMsg = QString("Apollo OTP pairing error: %1").arg(e.what());
            qDebug() << "PendingOTPPairingTask: General error:" << errorMsg;
            emit pairingCompleted(m_Computer, errorMsg);
        }
    }

    ComputerManager* m_ComputerManager;
    NvComputer* m_Computer;
    QString m_Pin;
    QString m_Passphrase;
};

void ComputerManager::pairHostWithOTP(NvComputer* computer, QString pin, QString passphrase)
{
    // Punt to a worker thread to avoid stalling the
    // UI while waiting for OTP pairing to complete
    PendingOTPPairingTask* pairing = new PendingOTPPairingTask(this, computer, pin, passphrase);
    QThreadPool::globalInstance()->start(pairing);
}

class PendingQuitTask : public QObject, public QRunnable
{
    Q_OBJECT

public:
    PendingQuitTask(ComputerManager* computerManager, NvComputer* computer,
                    int expectedAppId, int requestId,
                    int replacementAppId, QString replacementAppUuid,
                    QString replacementAppName, quint64 replacementCatalogGeneration,
                    bool replacementAllowIncompleteCatalog,
                    QString expectedRunningAppUuid, QString expectedRunningAppName)
        : m_Computer(computer), m_ExpectedAppId(expectedAppId), m_RequestId(requestId),
          m_ReplacementAppId(replacementAppId),
          m_ReplacementAppUuid(std::move(replacementAppUuid)),
          m_ReplacementAppName(std::move(replacementAppName)),
          m_ReplacementCatalogGeneration(replacementCatalogGeneration),
          m_ReplacementAllowIncompleteCatalog(replacementAllowIncompleteCatalog),
          m_ExpectedRunningAppUuid(std::move(expectedRunningAppUuid)),
          m_ExpectedRunningAppName(std::move(expectedRunningAppName))
    {
        connect(this, &PendingQuitTask::quitAppFailed,
                computerManager, &ComputerManager::handleQuitAppFailed);
        connect(this, &PendingQuitTask::quitAppSucceeded,
                computerManager, &ComputerManager::handleQuitAppSucceeded);
        connect(this, &PendingQuitTask::quitTaskFinished,
                computerManager, &ComputerManager::handleQuitTaskFinished);
    }

signals:
    void quitAppFailed(int requestId, NvComputer* computer, QString error);
    void quitAppSucceeded(int requestId, NvComputer* computer);
    void quitTaskFinished(NvComputer* computer);

private:
    void run()
    {
        struct FinishNotifier {
            PendingQuitTask* task;
            ~FinishNotifier() {
                emit task->quitTaskFinished(task->m_Computer);
            }
        } finishNotifier{this};

        NvHTTP http(m_Computer);
        auto reportFailure = [&](const QString& message) {
            emit quitAppFailed(m_RequestId, m_Computer, message);
        };
        auto ownsPendingRequest = [&]() {
            QReadLocker lock(&m_Computer->lock);
            return m_Computer->pendingQuit &&
                    m_Computer->pendingQuitRequestId == m_RequestId;
        };
        auto replacementIdentityMatches = [&](const QVector<NvApp>& appList,
                                               bool appListComplete,
                                               quint64 catalogGeneration) {
            if (m_ReplacementAppId == 0) {
                return true;
            }
            if (!appListComplete) {
                return m_ReplacementAllowIncompleteCatalog &&
                        catalogGeneration == m_ReplacementCatalogGeneration;
            }
            if (!m_ReplacementAllowIncompleteCatalog &&
                    catalogGeneration != m_ReplacementCatalogGeneration) {
                return false;
            }
            int idMatches = 0;
            int idUuidMatches = 0;
            int exactMatches = 0;
            for (const NvApp& candidate : appList) {
                if (candidate.id != m_ReplacementAppId) {
                    continue;
                }
                idMatches++;
                if (candidate.uuid == m_ReplacementAppUuid) {
                    idUuidMatches++;
                    if (candidate.name == m_ReplacementAppName) {
                        exactMatches++;
                    }
                }
            }
            const bool uniquelyAddressable = !m_ReplacementAppUuid.isEmpty()
                    ? idUuidMatches == 1
                    : idMatches == 1;
            return exactMatches == 1 && uniquelyAddressable;
        };
        auto replacementStillAuthorized = [&]() {
            if (m_ReplacementAppId == 0) {
                return true;
            }
            bool appListComplete = false;
            quint64 catalogGeneration = 0;
            const QVector<NvApp> appList = m_Computer->snapshotAppList(
                        &appListComplete, nullptr, &catalogGeneration);
            return replacementIdentityMatches(appList, appListComplete,
                                              catalogGeneration);
        };
        const bool hasExpectedRunningIdentity =
                !m_ExpectedRunningAppUuid.isEmpty() ||
                !m_ExpectedRunningAppName.isEmpty();
        quint64 confirmedRunningCatalogGeneration = 0;
        bool confirmedRunningCatalogComplete = false;
        auto expectedRunningIdentityMatches = [&](const QVector<NvApp>& appList,
                                                  bool appListComplete) {
            if (!hasExpectedRunningIdentity) {
                // Standalone and GUI shared-catalog callers do not supply a
                // confirmed running identity and retain existing checks.
                return true;
            }
            if (m_ExpectedAppId == 0) {
                return false;
            }
            if (!appListComplete) {
                // Only a complete shared catalog can verify the running row;
                // incomplete/direct-fetch flows retain host numeric checks.
                return true;
            }
            int idMatches = 0;
            int idUuidMatches = 0;
            int exactMatches = 0;
            for (const NvApp& candidate : appList) {
                if (candidate.id != m_ExpectedAppId) {
                    continue;
                }
                idMatches++;
                if (candidate.uuid == m_ExpectedRunningAppUuid) {
                    idUuidMatches++;
                    if (candidate.name == m_ExpectedRunningAppName) {
                        exactMatches++;
                    }
                }
            }
            // The host only reports currentgame as a numeric ID, so duplicate
            // numeric-ID rows are ambiguous for a host-wide cancel even when
            // the supplied UUID matches one of them.
            if (idMatches != 1 || exactMatches != 1) {
                return false;
            }
            if (!m_ExpectedRunningAppUuid.isEmpty() && idUuidMatches != 1) {
                return false;
            }
            return true;
        };
        auto runningIdentityStillAuthorized = [&]() {
            if (!hasExpectedRunningIdentity) {
                return true;
            }
            bool appListComplete = false;
            quint64 catalogGeneration = 0;
            const QVector<NvApp> appList = m_Computer->snapshotAppList(
                        &appListComplete, nullptr, &catalogGeneration);
            if (!appListComplete) {
                return true;
            }
            if (!expectedRunningIdentityMatches(appList, true)) {
                return false;
            }
            confirmedRunningCatalogGeneration = catalogGeneration;
            confirmedRunningCatalogComplete = true;
            return true;
        };

        try {
            // Do not issue the host-wide cancel if the cached running app
            // changed since the user confirmed quitting it. A caller that
            // supplied a confirmed running identity (CLI fresh fetch) cannot
            // trust the cached currentGameId, which the fresh fetch does not
            // update: the stale 0 or different id must be deferred to the
            // fresh host read below instead of rejecting the live target.
            bool expectedMatches = false;
            bool needHostIdleCheck = false;
            bool deferToHostVerification = false;
            const bool hasConfirmedRunningIdentity =
                    hasExpectedRunningIdentity && m_ExpectedAppId != 0;
            bool failQuit = false;
            {
                QWriteLocker lock(&m_Computer->lock);
                if (!m_Computer->pendingQuit ||
                        m_Computer->pendingQuitRequestId != m_RequestId) {
                    // Superseded by a newer quit request; that requester has
                    // already settled this older request.
                    return;
                }
                if (m_Computer->currentGameId == m_ExpectedAppId) {
                    expectedMatches = true;
                } else if (hasConfirmedRunningIdentity) {
                    // Confirmed running identity: proceed to the live host
                    // read and decide from the host result.
                    deferToHostVerification = true;
                } else if (m_ExpectedAppId != 0 && m_Computer->currentGameId == 0) {
                    // The app exited itself and a poll recorded idle first.
                    // Verify the host is still idle without sending cancel.
                    needHostIdleCheck = true;
                } else {
                    failQuit = true;
                }
            }
            if (!expectedMatches && !needHostIdleCheck && !deferToHostVerification) {
                if (failQuit) {
                    reportFailure(tr("The running application changed before it could be quit. Please try again."));
                }
                return;
            }

            auto failWithoutCancel = [&]() {
                reportFailure(tr("The running application changed before it could be quit. Please try again."));
            };

            if (!replacementStillAuthorized()) {
                reportFailure(tr("The selected application could not be verified before quitting."));
                return;
            }

            quint64 verifiedGeneration = 0;
            quint64 verifiedIdleTimestamp = 0;

            // Verify the live host app immediately before any host-wide
            // cancel. Retry transient read failures a few times before
            // declaring the target unverified; confirmed idle/different states
            // still resolve immediately.
            auto verifyHostRunningApp = [&](quint64* generation, quint64* idleTimestamp) {
                std::exception_ptr lastException;
                const int kHostVerificationAttempts = 3;
                for (int attempt = 0; attempt < kHostVerificationAttempts; attempt++) {
                    try {
                        return http.getVerifiedRunningApp(generation, idleTimestamp);
                    } catch (...) {
                        lastException = std::current_exception();
                        if (attempt + 1 < kHostVerificationAttempts) {
                            qWarning() << "Transient failure verifying quit target for"
                                       << m_Computer->name << "- retrying";
                            QThread::msleep(250);
                        }
                    }
                }
                std::rethrow_exception(lastException);
            };
            const int hostRunningAppId = verifyHostRunningApp(&verifiedGeneration,
                                                              &verifiedIdleTimestamp);
            if (m_ExpectedAppId == 0 || needHostIdleCheck) {
                // Cached-idle standalone quit and a positive target that is
                // already cached idle must still contact the host so a new
                // session started since discovery is not reported as quit.
                if (hostRunningAppId != 0) {
                    failWithoutCancel();
                    return;
                }
            } else if (hostRunningAppId == 0) {
                // Host already reports idle: treat the target as stopped
                // without sending a host-wide cancel.
            } else if (hostRunningAppId != m_ExpectedAppId) {
                failWithoutCancel();
                return;
            } else {
                if (!ownsPendingRequest()) {
                    return;
                }
                if (!replacementStillAuthorized()) {
                    reportFailure(tr("The selected application could not be verified before quitting."));
                    return;
                }
                if (!runningIdentityStillAuthorized()) {
                    failWithoutCancel();
                    return;
                }
                {
                    QWriteLocker lock(&m_Computer->lock);
                    if (!m_Computer->pendingQuit ||
                            m_Computer->pendingQuitRequestId != m_RequestId) {
                        return;
                    }
                    // Recheck the cached observation and current complete
                    // catalog immediately before the host-wide cancel. Polling
                    // may have committed a remapped or duplicated catalog
                    // after the earlier snapshot check.
                    const int cachedRunningAppId = m_Computer->currentGameId;
                    const bool replacementInvalid = !replacementIdentityMatches(
                            m_Computer->appList, m_Computer->appListComplete,
                            m_Computer->catalogGeneration);
                    const bool runningIdentityInvalid = hasExpectedRunningIdentity &&
                            !expectedRunningIdentityMatches(m_Computer->appList,
                                                            m_Computer->appListComplete);
                    const bool runningCatalogChanged = hasExpectedRunningIdentity &&
                            m_Computer->appListComplete &&
                            confirmedRunningCatalogComplete &&
                            m_Computer->catalogGeneration != confirmedRunningCatalogGeneration;
                    // Ignore a conflicting cached app ID whose observation
                    // predates the verified host read; only a newer cached
                    // observation represents a genuine app switch.
                    const bool cachedRunningAppChanged =
                            cachedRunningAppId != 0 &&
                            cachedRunningAppId != m_ExpectedAppId &&
                            m_Computer->runningStateObservationTimestamp > verifiedIdleTimestamp;
                    if (cachedRunningAppChanged ||
                            replacementInvalid ||
                            runningIdentityInvalid ||
                            runningCatalogChanged) {
                        failQuit = true;
                    }
                    else {
                        // Commit to host dispatch atomically with the request
                        // ownership check above, so a concurrent
                        // quitRunningApp() can distinguish a request that is
                        // already dispatching (or whose outcome is unknown)
                        // from one that can still be safely superseded.
                        m_Computer->pendingQuitDispatchCommitted = true;
                    }
                }
                if (failQuit) {
                    failWithoutCancel();
                    return;
                }
                // Residual remote race: the host can still change apps between
                // the verified preflight above and this host-wide cancel.
                http.quitApp(&verifiedGeneration, &verifiedIdleTimestamp);
            }

            // Host is verified idle. Record the idle boundary so late poll
            // replies for the old app cannot restore its running ID, then
            // treat cached expected-ID observations at/before the boundary as
            // pre-verification stale and newer ones as successors.
            bool publishCompletion = false;
            failQuit = false;
            for (int settleAttempt = 0; settleAttempt < 2; settleAttempt++) {
                bool needsFreshIdleVerification = false;
                publishCompletion = false;
                failQuit = false;
                {
                    QWriteLocker lock(&m_Computer->lock);
                    if (!m_Computer->pendingQuit ||
                            m_Computer->pendingQuitRequestId != m_RequestId) {
                        return;
                    }
                    const bool cachedIdle = m_Computer->currentGameId == 0;
                    const bool expectedIdMatches = m_Computer->currentGameId == m_ExpectedAppId;
                    const bool generationMatches = m_ExpectedAppId == 0 ||
                            m_Computer->runningStateGeneration == verifiedGeneration;
                    const bool preVerificationStale = m_ExpectedAppId != 0 &&
                            expectedIdMatches &&
                            (m_Computer->runningStateObservationTimestamp < verifiedIdleTimestamp ||
                             (m_Computer->runningStateObservationTimestamp == verifiedIdleTimestamp &&
                              generationMatches));
                    if (verifiedIdleTimestamp != 0) {
                        m_Computer->verifiedIdleTimestamp = verifiedIdleTimestamp;
                        if (m_Computer->runningStateObservationTimestamp < verifiedIdleTimestamp) {
                            m_Computer->runningStateObservationTimestamp = verifiedIdleTimestamp;
                        }
                    }
                    if (cachedIdle || (expectedIdMatches && (m_ExpectedAppId == 0 || preVerificationStale))) {
                        m_Computer->currentGameId = 0;
                        publishCompletion = true;
                    } else if (expectedIdMatches) {
                        // A poll response timestamped after the quit boundary
                        // can still contain a pre-cancel sample that arrived
                        // late. Obtain a fresh live idle observation before
                        // declaring the quit conflicting.
                        needsFreshIdleVerification = true;
                    } else {
                        // A successor app was observed; let that state stand
                        // and report the cancelled quit attempt.
                        failQuit = true;
                    }
                }

                if (!needsFreshIdleVerification) {
                    break;
                }
                if (settleAttempt + 1 >= 2) {
                    failQuit = true;
                    publishCompletion = false;
                    break;
                }
                if (!ownsPendingRequest()) {
                    return;
                }
                const int freshHostRunningAppId =
                        verifyHostRunningApp(&verifiedGeneration, &verifiedIdleTimestamp);
                if (freshHostRunningAppId != 0) {
                    // The running app (same-ID replacement or another app) is
                    // confirmed present after the cancel; do not clear it.
                    failQuit = true;
                    publishCompletion = false;
                    break;
                }
            }
            if (publishCompletion) {
                emit quitAppSucceeded(m_RequestId, m_Computer);
            } else if (failQuit) {
                reportFailure(tr("The running application changed before it could be quit. Please try again."));
            }
        } catch (const GfeHttpResponseException& e) {
            if (e.getStatusCode() == 599) {
                // 599 is a special code we make a custom message for
                reportFailure(tr("The running game wasn't started by this PC. "
                                      "You must quit the game on the host PC manually or use the device that originally started the game."));
            }
            else {
                reportFailure(e.toQString());
            }
        } catch (const QtNetworkReplyException& e) {
            reportFailure(e.toQString());
        } catch (const std::exception& e) {
            reportFailure(QString::fromUtf8(e.what()));
        }
    }

    NvComputer* m_Computer;
    int m_ExpectedAppId;
    int m_RequestId;
    int m_ReplacementAppId;
    QString m_ReplacementAppUuid;
    QString m_ReplacementAppName;
    quint64 m_ReplacementCatalogGeneration;
    bool m_ReplacementAllowIncompleteCatalog;
    QString m_ExpectedRunningAppUuid;
    QString m_ExpectedRunningAppName;
};

int ComputerManager::quitRunningApp(NvComputer* computer, int expectedAppId,
                                    int replacementAppId,
                                    QString replacementAppUuid,
                                    QString replacementAppName,
                                    quint64 replacementCatalogGeneration,
                                    bool replacementAllowIncompleteCatalog,
                                    QString expectedRunningAppUuid,
                                    QString expectedRunningAppName)
{
    int previousRequestId = 0;
    int requestId;
    {
        QWriteLocker lock(&computer->lock);
        if (computer->deleteRequested || computer->deleteScheduled) {
            return 0;
        }
        if (computer->pendingQuit && computer->pendingQuitRequestId != 0) {
            if (computer->pendingQuitDispatchCommitted) {
                // The previous worker has already committed to host dispatch
                // (or its outcome is still unknown). It cannot be prevented
                // from acting, so do not supersede it or emit a terminal
                // superseded result for it. The caller treats 0 as "not
                // started".
                return 0;
            }
            previousRequestId = computer->pendingQuitRequestId;
        }
        requestId = m_NextQuitRequestId++;
        computer->pendingQuit = true;
        computer->pendingQuitRequestId = requestId;
        computer->pendingQuitDispatchCommitted = false;
        computer->quitVerificationInFlight = true;
        ++computer->activeQuitTasks;
    }

    PendingQuitTask* quit = new PendingQuitTask(this, computer, expectedAppId, requestId,
                                                 replacementAppId, replacementAppUuid,
                                                 replacementAppName,
                                                 replacementCatalogGeneration,
                                                 replacementAllowIncompleteCatalog,
                                                 expectedRunningAppUuid,
                                                 expectedRunningAppName);
    QThreadPool::globalInstance()->start(quit);

    if (previousRequestId != 0 && previousRequestId != requestId) {
        emit quitAppCompleted(previousRequestId,
                              QVariant(tr("Quit request was superseded by a newer request.")));
    }
    return requestId;
}

void ComputerManager::stopPollingAsync()
{
    QWriteLocker lock(&m_Lock);

    Q_ASSERT(m_PollingRef > 0);
    if (--m_PollingRef > 0) {
        return;
    }

    // Delete machines that haven't been resolved yet
    while (!m_PendingResolution.isEmpty()) {
        MdnsPendingComputer* computer = m_PendingResolution.first();
        computer->deleteLater();
        m_PendingResolution.removeFirst();
    }

    // Delete the browser and server to stop discovery and refresh polling
    delete m_MdnsBrowser;
    m_MdnsBrowser = nullptr;
    m_MdnsServer.reset();

    // Interrupt all threads, but don't wait for them to terminate
    for (ComputerPollingEntry* entry : m_PollEntries) {
        entry->interrupt();
    }
}

void ComputerManager::addNewHostManually(QString address)
{
    QUrl url = QUrl::fromUserInput("art://" + address);
    if (url.isValid() && !url.host().isEmpty() && url.scheme() == "art") {
        // If there wasn't a port specified, use the default
        addNewHost(NvAddress(url.host(), url.port(DEFAULT_HTTP_PORT)), false);
    }
    else {
        emit computerAddCompleted(false, false);
    }
}

class PendingAddTask : public QObject, public QRunnable
{
    Q_OBJECT

public:
    PendingAddTask(ComputerManager* computerManager, NvAddress address, NvAddress mdnsIpv6Address, bool mdns)
        : m_ComputerManager(computerManager),
          m_Address(address),
          m_MdnsIpv6Address(mdnsIpv6Address),
          m_Mdns(mdns),
          m_AboutToQuit(false),
          m_AddFailureReported(false)
    {
        connect(this, &PendingAddTask::computerAddCompleted,
                computerManager, &ComputerManager::computerAddCompleted);
        connect(this, &PendingAddTask::computerStateChanged,
                computerManager, &ComputerManager::handleComputerStateChanged);
        connect(QCoreApplication::instance(), &QCoreApplication::aboutToQuit,
                this, &PendingAddTask::handleAboutToQuit);
    }

signals:
    void computerAddCompleted(QVariant success, QVariant detectedPortBlocking);

    void computerStateChanged(NvComputer* computer);

private:
    void handleAboutToQuit()
    {
        m_AboutToQuit = true;
    }

    void reportAddFailure(bool detectedPortBlocking)
    {
        if (m_Mdns || m_AboutToQuit || m_AddFailureReported) {
            return;
        }
        m_AddFailureReported = true;
        emit computerAddCompleted(false, detectedPortBlocking);
    }

    QString fetchServerInfo(NvHTTP& http)
    {
        QString serverInfo;

        // Do nothing if we're quitting
        if (m_AboutToQuit) {
            return QString();
        }

        try {
            // There's a race condition between GameStream servers reporting presence over
            // mDNS and the HTTPS server being ready to respond to our queries. To work
            // around this issue, we will issue the request again after a few seconds if
            // we see a ServiceUnavailableError error.
            try {
                serverInfo = http.getServerInfo(NvHTTP::NVLL_VERBOSE);
            } catch (const QtNetworkReplyException& e) {
                if (e.getError() == QNetworkReply::ServiceUnavailableError) {
                    qWarning() << "Retrying request in 5 seconds after ServiceUnavailableError";
                    QThread::sleep(5);
                    serverInfo = http.getServerInfo(NvHTTP::NVLL_VERBOSE);
                    qInfo() << "Retry successful";
                }
                else {
                    // Rethrow other errors
                    throw e;
                }
            }
            return serverInfo;
        } catch (...) {
            if (!m_Mdns) {
                unsigned int portTestResult;

                if (!m_AboutToQuit && !ComputerManager::isShuttingDown() &&
                        m_ComputerManager->m_Prefs->detectNetworkBlocking) {
                    // We failed to connect to the specified PC. Let's test to make sure this network
                    // isn't blocking Moonlight, so we can tell the user about it.
                    // Do not start this potentially slow helper once shutdown
                    // drain has begun.
                    portTestResult = LiTestClientConnectivity("qt.conntest.moonlight-stream.org", 443,
                                                              ML_PORT_FLAG_TCP_47984 | ML_PORT_FLAG_TCP_47989);
                }
                else {
                    portTestResult = 0;
                }

                reportAddFailure(portTestResult != 0 && portTestResult != ML_TEST_RESULT_INCONCLUSIVE);
            }
            return QString();
        }
    }

    void run()
    {
        if (ComputerManager::isShuttingDown()) {
            reportAddFailure(false);
            return;
        }
        NvHTTP http(m_Address, 0, QSslCertificate());

        qInfo() << "Processing new PC at" << m_Address.toString() << "from" << (m_Mdns ? "mDNS" : "user") << "with IPv6 address" << m_MdnsIpv6Address.toString();

        // Perform initial serverinfo fetch over HTTP since we don't know which cert to use
        QString serverInfo = fetchServerInfo(http);
        if (serverInfo.isEmpty() && !m_MdnsIpv6Address.isNull()) {
            // Retry using the global IPv6 address if the IPv4 or link-local IPv6 address fails
            http.setAddress(m_MdnsIpv6Address);
            serverInfo = fetchServerInfo(http);
        }
        if (serverInfo.isEmpty()) {
            reportAddFailure(false);
            return;
        }

        // Create initial newComputer using HTTP serverinfo with no pinned cert
        std::unique_ptr<NvComputer> newComputer;
        try {
            newComputer.reset(new NvComputer(http, serverInfo));
        } catch (...) {
            qWarning() << "Failed to parse server info for" << m_Address.toString();
            reportAddFailure(false);
            return;
        }

        // Check if we have a record of this host UUID to pull the pinned cert
        NvComputer* existingComputer;
        {
            QReadLocker lock(&m_ComputerManager->m_Lock);
            existingComputer = m_ComputerManager->m_KnownHosts.value(newComputer->uuid);
            if (existingComputer != nullptr) {
                http.setServerCert(existingComputer->serverCert);
            }
        }

        // Fetch serverinfo again over HTTPS with the pinned cert
        bool httpsModesReplaced = false;
        if (existingComputer != nullptr) {
            Q_ASSERT(http.httpsPort() != 0);
            serverInfo = fetchServerInfo(http);
            if (serverInfo.isEmpty()) {
                reportAddFailure(false);
                return;
            }

            // Only replace bootstrap display modes when this fetch actually used
            // the pinned HTTPS path (not HTTP fallback for a host without a cert).
            const bool pinnedHttpsFetch = !http.serverCert().isNull() && http.httpsPort() != 0;

            // Update the polled computer with the HTTPS information
            try {
                NvComputer httpsComputer(http, serverInfo);
                newComputer->update(httpsComputer);
                if (pinnedHttpsFetch) {
                    // Do not promote unauthenticated HTTP bootstrap modes. Replace
                    // them with the pinned HTTPS result (empty if parsing was
                    // rejected or the authenticated list is empty). For existing
                    // hosts, an empty result leaves cached modes intact because
                    // update() ignores empty lists.
                    newComputer->displayModes = httpsComputer.displayModes;
                    httpsModesReplaced = true;
                }
            } catch (...) {
                qWarning() << "Failed to parse HTTPS server info for" << m_Address.toString();
                reportAddFailure(false);
                return;
            }
        }

        if (hasDuplicateNonzeroAppIds(newComputer->appList) && newComputer->apolloVersion.isEmpty()) {
            qWarning() << "Rejecting duplicate app IDs for non-Apollo host" << newComputer->name;
            reportAddFailure(false);
            return;
        }

        // Update addresses depending on the context
        if (m_Mdns) {
            // Only update local address if we actually reached the PC via this address.
            // If we reached it via the IPv6 address after the local address failed,
            // don't store the non-working local address.
            if (http.address() == m_Address) {
                newComputer->localAddress = m_Address;
            }

            // Get the WAN IP address using STUN if we're on mDNS over IPv4
            if (!m_AboutToQuit && !ComputerManager::isShuttingDown() &&
                    QHostAddress(newComputer->localAddress.address()).protocol() == QAbstractSocket::IPv4Protocol) {
                quint32 addr;
                int err = LiFindExternalAddressIP4("stun.moonlight-stream.org", 3478, &addr);
                if (err == 0) {
                    newComputer->setRemoteAddress(QHostAddress(qFromBigEndian(addr)));
                }
                else {
                    qWarning() << "STUN failed to get WAN address:" << err;
                }
            }

            if (!m_MdnsIpv6Address.isNull()) {
                Q_ASSERT(QHostAddress(m_MdnsIpv6Address.address()).protocol() == QAbstractSocket::IPv6Protocol);
                newComputer->ipv6Address = m_MdnsIpv6Address;
            }
        }
        else {
            newComputer->manualAddress = m_Address;
        }

        QHostAddress hostAddress(m_Address.address());
        bool addressIsSiteLocalV4 =
                hostAddress.isInSubnet(QHostAddress("10.0.0.0"), 8) ||
                hostAddress.isInSubnet(QHostAddress("172.16.0.0"), 12) ||
                hostAddress.isInSubnet(QHostAddress("192.168.0.0"), 16);

        {
            // Check if this PC already exists using opportunistic read lock
            m_ComputerManager->m_Lock.lockForRead();
            NvComputer* existingComputer = m_ComputerManager->m_KnownHosts.value(newComputer->uuid);

            // If it doesn't already exist, convert to a write lock in preparation for updating.
            //
            // NB: ComputerManager's lock protects the host map itself, not the elements inside.
            // Those are protected by their individual locks. Since we only mutate the map itself
            // when the PC doesn't exist, we need the lock in write-mode for that case only.
            if (existingComputer == nullptr) {
                m_ComputerManager->m_Lock.unlock();
                m_ComputerManager->m_Lock.lockForWrite();

                // Since we had to unlock to lock for write, someone could have raced and added
                // this PC before us. We have to check again whether it already exists.
                existingComputer = m_ComputerManager->m_KnownHosts.value(newComputer->uuid);
            }

            if (existingComputer != nullptr) {
                if (existingComputer->isDeletePending()) {
                    m_ComputerManager->m_Lock.unlock();
                    qWarning() << "Rejecting add for host pending deletion:" << newComputer->name;
                    if (!m_Mdns) {
                        reportAddFailure(false);
                    }
                    return;
                }

                // If another add inserted this UUID before we could run the
                // pinned HTTPS fetch, never promote unauthenticated HTTP modes.
                if (!httpsModesReplaced) {
                    newComputer->displayModes.clear();
                }

                // Fold it into the existing PC
                bool changed = existingComputer->update(*newComputer);
                newComputer.reset();

                // Drop the lock before notifying
                m_ComputerManager->m_Lock.unlock();

                // For non-mDNS clients, let them know it succeeded
                if (!m_Mdns) {
                    emit computerAddCompleted(true, false);
                }

                // Tell our client if something changed
                if (changed) {
                    qInfo() << existingComputer->name << "is now at" << existingComputer->activeAddress.toString();
                    emit computerStateChanged(existingComputer);
                }
            }
            else {
                NvComputer* addedComputer = newComputer.release();

                // Store this in our active sets
                m_ComputerManager->m_KnownHosts[addedComputer->uuid] = addedComputer;

                // Start polling if enabled (write lock required)
                m_ComputerManager->startPollingComputer(addedComputer);

                // Drop the lock before notifying
                m_ComputerManager->m_Lock.unlock();

                // If this wasn't added via mDNS but it is a RFC 1918 IPv4 address and not a VPN,
                // go ahead and do the STUN request now to populate an external address.
                if (!m_AboutToQuit && !ComputerManager::isShuttingDown() &&
                        !m_Mdns && addressIsSiteLocalV4 && addedComputer->getActiveAddressReachability() != NvComputer::RI_VPN) {
                    quint32 addr;
                    int err = LiFindExternalAddressIP4("stun.moonlight-stream.org", 3478, &addr);
                    if (err == 0) {
                        addedComputer->setRemoteAddress(QHostAddress(qFromBigEndian(addr)));
                    }
                    else {
                        qWarning() << "STUN failed to get WAN address:" << err;
                    }
                }

                // For non-mDNS clients, let them know it succeeded
                if (!m_Mdns) {
                    emit computerAddCompleted(true, false);
                }

                // Tell our client about this new PC
                emit computerStateChanged(addedComputer);
            }
        }
    }

    ComputerManager* m_ComputerManager;
    NvAddress m_Address;
    NvAddress m_MdnsIpv6Address;
    bool m_Mdns;
    bool m_AboutToQuit;
    bool m_AddFailureReported;
};

void ComputerManager::addNewHost(NvAddress address, bool mdns, NvAddress mdnsIpv6Address)
{
    if (isShuttingDown()) {
        qWarning() << "Ignoring host add during shutdown:" << address.toString();
        if (!mdns) {
            emit computerAddCompleted(false, false);
        }
        return;
    }
    // Punt to a worker thread to avoid stalling the
    // UI while waiting for serverinfo query to complete
    PendingAddTask* addTask = new PendingAddTask(this, address, mdnsIpv6Address, mdns);
    QThreadPool::globalInstance()->start(addTask);
}

// TODO: Use QRandomGenerator when we drop Qt 5.9 support
QString ComputerManager::generatePinString()
{
    std::uniform_int_distribution<int> dist(0, 9999);
    std::random_device rd;
    std::mt19937 engine(rd());

    return QString::asprintf("%04u", dist(engine));
}

#include "computermanager.moc"
