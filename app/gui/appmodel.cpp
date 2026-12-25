#include "appmodel.h"

namespace {

struct LiveAppResolution
{
    int index = -1;
    bool conflict = false;
};

// Match a selected UI row to the current live catalog without letting a stale
// numeric ID rebind to a different app. A unique known UUID wins (including
// after a numeric ID change); otherwise a unique numeric ID is used only when
// the selected row and live row do not carry conflicting known identities.
LiveAppResolution resolveLiveAppForSelection(const NvApp& selected,
                                                const QVector<NvApp>& liveApps,
                                                const QHash<QString, int>* originalUuidCounts = nullptr)
{
    LiveAppResolution resolution;
    bool uuidReassignmentBlocked = false;

    int uuidMatches = 0;
    if (!selected.uuid.isEmpty()) {
        int uuidMatchIndex = -1;
        for (int i = 0; i < liveApps.size(); i++) {
            const NvApp& app = liveApps.at(i);
            if (!app.uuid.isEmpty() && app.uuid == selected.uuid) {
                uuidMatches++;
                uuidMatchIndex = i;
            }
        }
        if (uuidMatches == 1) {
            const bool originalUuidUnique = originalUuidCounts == nullptr ||
                    originalUuidCounts->value(selected.uuid) == 1;
            if (originalUuidUnique) {
                resolution.index = uuidMatchIndex;
                return resolution;
            }
            uuidReassignmentBlocked = true;
        }
    }

    int idMatches = 0;
    int idMatchIndex = -1;
    for (int i = 0; i < liveApps.size(); i++) {
        if (liveApps.at(i).id == selected.id) {
            idMatches++;
            idMatchIndex = i;
        }
    }

    if (idMatches == 1) {
        const NvApp& candidate = liveApps.at(idMatchIndex);
        if (selected.uuid.isEmpty()) {
            if (candidate.uuid.isEmpty()) {
                resolution.index = idMatchIndex;
            }
            else {
                // A UUID-less stale row cannot claim a live row that now has
                // a known UUID identity.
                resolution.conflict = true;
            }
        }
        else if (candidate.uuid.isEmpty() || candidate.uuid == selected.uuid) {
            resolution.index = idMatchIndex;
        }
        else {
            resolution.conflict = true;
        }
        return resolution;
    }

    // Ambiguous numeric IDs, duplicate selected UUIDs, or a UUID-only
    // reassignment blocked by original ambiguity cannot be verified.
    if (uuidReassignmentBlocked || idMatches > 1 ||
            (idMatches == 0 && uuidMatches > 1)) {
        resolution.conflict = true;
    }
    return resolution;
}

// Session launch and replacement authorization resolve the exact (ID, UUID)
// pair and then apply the same addressability rule Session itself uses.
// Preference resolution keeps the stricter resolveLiveAppForSelection rules.
LiveAppResolution resolveSessionTargetByIdentity(int appId,
                                                 const QString& appUuid,
                                                 const QVector<NvApp>& liveApps)
{
    LiveAppResolution resolution;
    int matchIndex = -1;
    int matches = 0;
    for (int i = 0; i < liveApps.size(); i++) {
        const NvApp& app = liveApps.at(i);
        if (app.id == appId && app.uuid == appUuid) {
            matches++;
            matchIndex = i;
        }
    }
    if (matches == 1 &&
            ComputerManager::isAppUniquelyAddressable(liveApps, matchIndex)) {
        resolution.index = matchIndex;
    }
    else if (matches > 1) {
        resolution.conflict = true;
    }
    return resolution;
}

} // namespace

void AppModel::setShuttingDown(bool shuttingDown)
{
    ComputerManager::setShuttingDown(shuttingDown);
}

bool AppModel::isShuttingDown() const
{
    return ComputerManager::isShuttingDown();
}

AppModel::AppModel(QObject *parent)
    : QAbstractListModel(parent)
{
    connect(&m_BoxArtManager, &BoxArtManager::boxArtLoadComplete,
            this, &AppModel::handleBoxArtLoaded);
}

void AppModel::initialize(ComputerManager* computerManager, int computerIndex, bool showHiddenGames)
{
    m_ComputerManager = computerManager;
    connect(m_ComputerManager, &ComputerManager::computerStateChanged,
            this, &AppModel::handleComputerStateChanged);

    Q_ASSERT(computerIndex < m_ComputerManager->getComputers().count());
    m_Computer = m_ComputerManager->getComputers().at(computerIndex);
    m_ShowHiddenGames = showHiddenGames;

    const HiddenPresentationState hiddenState =
            m_ComputerManager->getHiddenPresentationState(m_Computer->uuid);
    m_VerifiedHiddenApps = hiddenState.verifiedHiddenApps;
    m_VerifiedCatalogUuidCounts = hiddenState.catalogUuidCounts;
    m_VerifiedCatalogIdNameCounts = hiddenState.catalogIdNameCounts;

    bool appListComplete = false;
    int runningAppId = 0;
    QVector<NvApp> appList = m_Computer->snapshotAppList(&appListComplete, &runningAppId);
    m_CurrentGameId = runningAppId;
    if (updateAppList(appList, appListComplete)) {
        emit appListVerificationCompleted();
    }
}

int AppModel::getRunningAppId()
{
    return m_CurrentGameId;
}

QString AppModel::getRunningAppName()
{
    if (m_CurrentGameId != 0) {
        for (int i = 0; i < m_AllApps.count(); i++) {
            if (m_AllApps[i].id == m_CurrentGameId) {
                return m_AllApps[i].name;
            }
        }
    }

    return nullptr;
}

QString AppModel::getRunningAppUuid()
{
    if (m_CurrentGameId != 0) {
        for (int i = 0; i < m_AllApps.count(); i++) {
            if (m_AllApps[i].id == m_CurrentGameId) {
                return m_AllApps[i].uuid;
            }
        }
    }

    return QString();
}

Session* AppModel::createVerifiedSession(const NvApp& selectedApp, bool allowDifferentRunningApp,
                                          bool* catalogSnapshotMismatch,
                                          quint64* catalogGenerationOut,
                                          bool automaticDirectLaunch)
{
    if (ComputerManager::isShuttingDown()) {
        qWarning() << "Refusing to create a session during application shutdown";
        return nullptr;
    }
    // Authorize the launch against one locked backend snapshot rather than
    // the model's cached completeness flag, which may not have processed the
    // latest poller state yet.
    bool appListComplete = false;
    int runningAppId = 0;
    quint64 catalogGeneration = 0;
    const QVector<NvApp> liveApps = m_Computer->snapshotAppList(&appListComplete, &runningAppId,
                                                                &catalogGeneration);
    if (catalogGenerationOut != nullptr) {
        *catalogGenerationOut = catalogGeneration;
    }
    if (catalogSnapshotMismatch != nullptr) {
        *catalogSnapshotMismatch = !appListComplete || liveApps != m_AllApps;
    }
    if (!appListComplete) {
        qWarning() << "Refusing to create a session from an unverified app catalog";
        return nullptr;
    }

    const LiveAppResolution resolution = resolveSessionTargetByIdentity(
                selectedApp.id, selectedApp.uuid, liveApps);
    if (resolution.index < 0) {
        qWarning() << "Refusing to create a session for missing or conflicting app:" << selectedApp.id;
        return nullptr;
    }

    const NvApp& liveApp = liveApps.at(resolution.index);
    if (liveApp != selectedApp) {
        qWarning() << "Refusing to create a session for changed app:" << selectedApp.id;
        return nullptr;
    }

    // A launch-now session must not resume a different app that is still
    // running on the host, nor resume an ID that maps to multiple catalog
    // rows. Quit-then-launch validates the next app before the old app is
    // quit and passes allowDifferentRunningApp.
    bool resume = false;
    if (!allowDifferentRunningApp && runningAppId != 0) {
        if (runningAppId != liveApp.id) {
            qWarning() << "Refusing to create a session while another app is running:" << runningAppId;
            return nullptr;
        }

        int runningIdMatches = 0;
        for (const NvApp& app : liveApps) {
            if (app.id == runningAppId) {
                runningIdMatches++;
            }
        }
        if (runningIdMatches != 1) {
            qWarning() << "Refusing to resume an ambiguous running app ID:" << runningAppId;
            return nullptr;
        }
        resume = true;
    }

    // Build the session from the validated snapshot row, not the model copy,
    // and carry the authorized launch/resume decision into the session.
    NvApp app = liveApp;
    return new Session(m_Computer, app, nullptr, resume, true, 0,
                       automaticDirectLaunch);
}

Session* AppModel::createSessionForApp(int appIndex, bool automaticDirectLaunch)
{
    if (appIndex < 0 || appIndex >= m_VisibleApps.count()) {
        qWarning() << "Invalid app index for session creation:" << appIndex;
        return nullptr;
    }

    bool catalogSnapshotMismatch = false;
    Session* session = createVerifiedSession(m_VisibleApps.at(appIndex), false,
                                             &catalogSnapshotMismatch, nullptr,
                                             automaticDirectLaunch);
    if (!session && automaticDirectLaunch && catalogSnapshotMismatch) {
        // The model has not adopted a newer complete catalog yet. Retry auto
        // Direct Launch once handleComputerStateChanged adopts it.
        m_DirectLaunchPending = true;
    }
    return session;
}

Session* AppModel::createSessionForAppIdentity(int appId, QString appUuid, QString appName)
{
    const LiveAppResolution resolution = resolveSessionTargetByIdentity(
                appId, appUuid, m_VisibleApps);
    if (resolution.index < 0) {
        qWarning() << "Refusing to launch changed or ambiguous app:" << appId << appName;
        return nullptr;
    }

    const NvApp& row = m_VisibleApps.at(resolution.index);
    if (row.id != appId || row.name != appName ||
            (appUuid.isEmpty() ? !row.uuid.isEmpty() : row.uuid != appUuid)) {
        qWarning() << "Refusing to launch changed app identity:" << appId << appName;
        return nullptr;
    }

    // This is the quit-then-launch path: the old app is validated and quit by
    // QuitSegue after this next session has been constructed.
    quint64 catalogGeneration = 0;
    Session* session = createVerifiedSession(row, true, nullptr, &catalogGeneration);
    if (!session) {
        m_HasReplacementAuthorization = false;
        return nullptr;
    }
    m_HasReplacementAuthorization = true;
    m_ReplacementAppId = appId;
    m_ReplacementAppUuid = appUuid;
    m_ReplacementAppName = appName;
    m_ReplacementCatalogGeneration = catalogGeneration;
    return session;
}

Session* AppModel::reacquireSessionForAppIdentity(int appId, QString appUuid, QString appName)
{
    if (ComputerManager::isShuttingDown() ||
            m_ComputerManager == nullptr || m_Computer == nullptr) {
        return nullptr;
    }
    if (!m_ComputerManager->beginCatalogFetch(m_Computer)) {
        return nullptr;
    }
    struct CatalogFetchGuard {
        ComputerManager* manager;
        NvComputer* computer;
        ~CatalogFetchGuard() {
            manager->endCatalogFetch(computer);
        }
    } catalogFetchGuard{m_ComputerManager, m_Computer};

    bool appListComplete = false;
    int runningAppId = 0;
    quint64 baselineGeneration = 0;
    const QVector<NvApp> initialApps = m_Computer->snapshotAppList(
            &appListComplete, &runningAppId, &baselineGeneration);

    auto createFromCompleteSnapshot = [&](const QVector<NvApp>& apps,
                                          int snapshotRunningAppId,
                                          quint64 snapshotGeneration) -> Session* {
        if (ComputerManager::isShuttingDown() || snapshotRunningAppId != 0) {
            return nullptr;
        }
        if (apps.isEmpty() ||
                !ComputerManager::isAppListAdmissible(apps, m_Computer->apolloVersion)) {
            m_HasReplacementAuthorization = false;
            return nullptr;
        }
        const LiveAppResolution resolution = resolveSessionTargetByIdentity(
                    appId, appUuid, apps);
        if (resolution.index < 0) {
            m_HasReplacementAuthorization = false;
            return nullptr;
        }
        const NvApp& row = apps.at(resolution.index);
        if (row.id != appId || row.name != appName ||
                (appUuid.isEmpty() ? !row.uuid.isEmpty() : row.uuid != appUuid) ||
                !ComputerManager::isAppUniquelyAddressable(apps, resolution.index)) {
            m_HasReplacementAuthorization = false;
            return nullptr;
        }
        NvApp app = row;
        Session* session = new Session(m_Computer, app, nullptr, false, true, 0, false);
        m_HasReplacementAuthorization = true;
        m_ReplacementAppId = appId;
        m_ReplacementAppUuid = appUuid;
        m_ReplacementAppName = appName;
        m_ReplacementCatalogGeneration = snapshotGeneration;
        return session;
    };

    if (appListComplete) {
        return createFromCompleteSnapshot(initialApps, runningAppId, baselineGeneration);
    }
    if (appId == 0) {
        return nullptr;
    }

    // Shared catalog lost authority after the old app was stopped. Perform a
    // fresh authoritative fetch for the exact replacement identity instead of
    // leaving the prepared Session to reject with no recovery path.
    NvApp fetchedSelected;
    bool fetchedAuthoritative = false;
    try {
        NvHTTP http(m_Computer);
        bool fetchedComplete = false;
        const QVector<NvApp> fetchedApps = http.getAppList(&fetchedComplete);
        if (fetchedComplete && !fetchedApps.isEmpty() &&
                ComputerManager::isAppListAdmissible(fetchedApps, m_Computer->apolloVersion)) {
            int idMatches = 0;
            int idUuidMatches = 0;
            int exactMatches = 0;
            int exactIndex = -1;
            for (int i = 0; i < fetchedApps.size(); i++) {
                const NvApp& candidate = fetchedApps.at(i);
                if (candidate.id != appId) {
                    continue;
                }
                idMatches++;
                if (candidate.uuid == appUuid) {
                    idUuidMatches++;
                    if (candidate.name == appName) {
                        exactMatches++;
                        exactIndex = i;
                    }
                }
            }
            const bool uniquelyAddressable = !appUuid.isEmpty()
                    ? idUuidMatches == 1
                    : idMatches == 1;
            if (exactMatches == 1 && uniquelyAddressable) {
                fetchedSelected = fetchedApps.at(exactIndex);
                fetchedAuthoritative = true;
            }
        }
    } catch (const std::exception&) {
        fetchedAuthoritative = false;
    } catch (...) {
        fetchedAuthoritative = false;
    }

    if (m_Computer->isDeletePending()) {
        return nullptr;
    }

    bool nowComplete = false;
    quint64 nowGeneration = 0;
    int nowRunningAppId = 0;
    const QVector<NvApp> nowApps = m_Computer->snapshotAppList(
            &nowComplete, &nowRunningAppId, &nowGeneration);
    if (nowRunningAppId != 0) {
        return nullptr;
    }
    if (nowComplete) {
        // A polling refresh may have made the shared catalog authoritative
        // while the independent fetch was in flight (or after it failed), so
        // revalidate exact identity against that locked snapshot.
        return createFromCompleteSnapshot(nowApps, nowRunningAppId, nowGeneration);
    }
    if (!fetchedAuthoritative || nowGeneration != baselineGeneration) {
        return nullptr;
    }

    // Intentional independently fetched authority contract (matching the CLI
    // post-stop recovery path): exact identity, uniqueness, catalog-generation
    // stability, and idle-host checks above authorize this Session without
    // requiring the shared catalog to become complete. The Session still
    // carries the direct-fetch generation token for later validation.
    NvApp app = fetchedSelected;
    return new Session(m_Computer, app, nullptr, false, false, baselineGeneration, false);
}

bool AppModel::isRunningAppIdentity(int appId, QString appUuid, QString appName) const
{
    if (appId == 0) {
        return false;
    }

    QReadLocker lock(&m_Computer->lock);
    if (m_Computer->currentGameId != appId) {
        return false;
    }

    int runningIdMatches = 0;
    for (const NvApp& app : m_Computer->appList) {
        if (app.id == appId) {
            runningIdMatches++;
        }
    }
    if (runningIdMatches != 1) {
        return false;
    }

    NvApp selectedApp;
    selectedApp.id = appId;
    selectedApp.uuid = appUuid;
    selectedApp.name = appName;

    const LiveAppResolution resolution = resolveLiveAppForSelection(selectedApp, m_Computer->appList);
    if (resolution.index < 0) {
        return false;
    }

    const NvApp& liveApp = m_Computer->appList.at(resolution.index);
    return liveApp.id == appId && liveApp.name == appName &&
            (appUuid.isEmpty() ? liveApp.uuid.isEmpty() : liveApp.uuid == appUuid);
}

bool AppModel::canQuitRunningApp(int appId, QString appUuid, QString appName) const
{
    // Standalone quit only needs to confirm that the host still reports the
    // same running app ID. The catalog row may have disappeared while the
    // session is still running, so do not require resolving it here.
    Q_UNUSED(appUuid);
    Q_UNUSED(appName);
    if (appId == 0) {
        return false;
    }

    QReadLocker lock(&m_Computer->lock);
    return m_Computer->currentGameId == appId;
}

bool AppModel::isAppListComplete() const
{
    return m_AllAppsComplete;
}

int AppModel::getDirectLaunchAppIndex()
{
    // Cached rows may still carry directLaunch flags while a filtered or
    // incomplete catalog is displayed. Only an authoritative complete catalog
    // may select an automatic launch target.
    bool appListComplete = false;
    const QVector<NvApp> appList = m_Computer->snapshotAppList(&appListComplete);
    if (!appListComplete) {
        for (int i = 0; i < m_VisibleApps.count(); i++) {
            if (m_VisibleApps[i].directLaunch) {
                // Backend verification may already be complete again before
                // the model processes the incomplete notification.
                m_DirectLaunchPending = true;
                break;
            }
        }
        return -1;
    }
    if (!m_AllAppsComplete) {
        return -1;
    }
    if (appList != m_AllApps) {
        // The complete backend catalog is newer than the displayed rows.
        // Defer until handleComputerStateChanged adopts it and notify retry.
        m_DirectLaunchPending = true;
        return -1;
    }

    for (int i = 0; i < m_VisibleApps.count(); i++) {
        if (m_VisibleApps[i].directLaunch) {
            return i;
        }
    }

    return -1;
}

int AppModel::rowCount(const QModelIndex &parent) const
{
    // For list models only the root node (an invalid parent) should return the list's size. For all
    // other (valid) parents, rowCount() should return 0 so that it does not become a tree model.
    if (parent.isValid())
        return 0;

    return m_VisibleApps.count();
}

QVariant AppModel::data(const QModelIndex &index, int role) const
{
    if (!index.isValid())
        return QVariant();

    Q_ASSERT(index.row() < m_VisibleApps.count());
    NvApp app = m_VisibleApps.at(index.row());

    switch (role)
    {
    case NameRole:
        return app.name;
    case RunningRole:
        return m_Computer->currentGameId == app.id;
    case BoxArtRole:
        // FIXME: const-correctness
        return const_cast<BoxArtManager&>(m_BoxArtManager).loadBoxArt(m_Computer, app);
    case HiddenRole:
        return app.hidden;
    case AppIdRole:
        return app.id;
    case DirectLaunchRole:
        return app.directLaunch;
    case AppCollectorGameRole:
        return app.isAppCollectorGame;
    case AppUuidRole:
        return app.uuid;
    default:
        return QVariant();
    }
}

QHash<int, QByteArray> AppModel::roleNames() const
{
    QHash<int, QByteArray> names;

    names[NameRole] = "name";
    names[RunningRole] = "running";
    names[BoxArtRole] = "boxart";
    names[HiddenRole] = "hidden";
    names[AppIdRole] = "appid";
    names[DirectLaunchRole] = "directLaunch";
    names[AppCollectorGameRole] = "appCollectorGame";
    names[AppUuidRole] = "appUuid";

    return names;
}

int AppModel::quitRunningApp(int expectedAppId)
{
    return m_ComputerManager->quitRunningApp(m_Computer, expectedAppId);
}

int AppModel::quitRunningAppForSwitch(int expectedAppId,
                                      QString expectedRunningAppUuid,
                                      QString expectedRunningAppName)
{
    if (!m_HasReplacementAuthorization) {
        return 0;
    }
    return m_ComputerManager->quitRunningApp(
                m_Computer, expectedAppId,
                m_ReplacementAppId, m_ReplacementAppUuid,
                m_ReplacementAppName, m_ReplacementCatalogGeneration,
                false, expectedRunningAppUuid, expectedRunningAppName);
}

bool AppModel::matchKeptVisibleHiddenApp(KeptVisibleHiddenApp& identity,
                                           const QVector<NvApp>& appList,
                                           const QHash<QString, int>& uuidCounts,
                                           const QHash<int, int>& idCounts,
                                           int* matchedRowIndex) const
{
    int matchIndex = -1;
    if (!identity.uuid.isEmpty() &&
            uuidCounts.value(identity.uuid) == 1 &&
            m_VerifiedCatalogUuidCounts.value(identity.uuid) == 1) {
        for (int i = 0; i < appList.size(); i++) {
            const NvApp& app = appList.at(i);
            if (!app.uuid.isEmpty() && app.uuid == identity.uuid) {
                matchIndex = i;
                break;
            }
        }
    }

    if (matchIndex < 0 && identity.lastId != 0 &&
            idCounts.value(identity.lastId) == 1) {
        for (int i = 0; i < appList.size(); i++) {
            const NvApp& candidate = appList.at(i);
            if (candidate.id != identity.lastId) {
                continue;
            }

            bool compatible = false;
            if (identity.uuid.isEmpty()) {
                // A UUID-less exception follows a unique numeric ID even if
                // the row later gains a UUID.
                compatible = true;
            }
            else if (candidate.uuid.isEmpty()) {
                // The selected UUID may be temporarily omitted from the live
                // catalog, but only if it did not move to another row.
                compatible = uuidCounts.value(identity.uuid) == 0;
            }
            else {
                // The UUID fast path only runs when it is unique. A unique
                // numeric ID can still identify the row when the UUID is
                // duplicated, as long as the UUIDs are equal.
                compatible = candidate.uuid == identity.uuid;
            }
            if (compatible) {
                matchIndex = i;
            }
            break;
        }
    }

    if (matchIndex < 0) {
        return false;
    }

    const NvApp& matched = appList.at(matchIndex);
    identity.lastId = matched.id;
    if (identity.uuid.isEmpty() && !matched.uuid.isEmpty() &&
            uuidCounts.value(matched.uuid) == 1 &&
            m_VerifiedCatalogUuidCounts.value(matched.uuid) == 1) {
        identity.uuid = matched.uuid;
    }
    if (matchedRowIndex != nullptr) {
        *matchedRowIndex = matchIndex;
    }
    return true;
}

QVector<NvApp> AppModel::getVisibleApps(const QVector<NvApp>& appList)
{
    QHash<QString, int> uuidCounts;
    QHash<int, int> idCounts;
    for (const NvApp& app : appList) {
        if (!app.uuid.isEmpty()) {
            uuidCounts[app.uuid]++;
        }
        idCounts[app.id]++;
    }

    QVector<char> keptVisible(appList.size(), 0);
    for (KeptVisibleHiddenApp& identity : m_KeptVisibleHiddenApps) {
        int matchedIndex = -1;
        if (matchKeptVisibleHiddenApp(identity, appList, uuidCounts, idCounts,
                                      &matchedIndex) &&
                appList.at(matchedIndex).hidden) {
            keptVisible[matchedIndex] = 1;
        }
    }

    QVector<NvApp> visibleApps;

    for (int i = 0; i < appList.size(); i++) {
        const NvApp& app = appList.at(i);
        // Keep a hidden app visible only when the user just hid it in the
        // current grid. This allows them to easily uncheck the "Hide App"
        // checkbox if they checked it by mistake, without keeping rows that a
        // restored catalog marks hidden.
        if (m_ShowHiddenGames || !app.hidden || keptVisible.at(i)) {
            visibleApps.append(app);
        }
    }

    return visibleApps;
}

bool AppModel::updateAppList(QVector<NvApp> newList, bool appListComplete)
{
    const bool wasAppListComplete = m_AllAppsComplete;
    auto idNameKey = [](int id, const QString& name) {
        return QString::number(id) + QLatin1Char('\n') + name;
    };
    if (!appListComplete) {
        // Queued GUI updates may skip an intermediate complete catalog, so
        // refresh the verified history from the host-owned cache before
        // restoring presentation for this incomplete catalog.
        if (m_ComputerManager != nullptr && m_Computer != nullptr) {
            const HiddenPresentationState shared =
                    m_ComputerManager->getHiddenPresentationState(m_Computer->uuid);
            m_VerifiedHiddenApps = shared.verifiedHiddenApps;
            m_VerifiedCatalogUuidCounts = shared.catalogUuidCounts;
            m_VerifiedCatalogIdNameCounts = shared.catalogIdNameCounts;
        }
        // Incomplete catalogs do not get retained preferences applied, so
        // parsed rows default hidden=false. Preserve last verified hidden state
        // for matching rows, even if an intermediate incomplete catalog omitted
        // the row entirely, until a complete catalog verifies removal/unhide.
        auto matchesVerifiedHidden = [&](const NvApp& app) {
            if (!app.uuid.isEmpty()) {
                int newUuidMatches = 0;
                for (const NvApp& row : newList) {
                    if (!row.uuid.isEmpty() && row.uuid == app.uuid) {
                        newUuidMatches++;
                    }
                }
                if (newUuidMatches == 1 &&
                        m_VerifiedCatalogUuidCounts.value(app.uuid) == 1) {
                    int hiddenUuidMatches = 0;
                    for (const NvApp& hidden : m_VerifiedHiddenApps) {
                        if (!hidden.uuid.isEmpty() && hidden.uuid == app.uuid) {
                            hiddenUuidMatches++;
                        }
                    }
                    // A unique UUID verified in the complete catalog already
                    // identifies this row. If it was not a verified hidden
                    // row, it was verified visible and must not inherit Hidden
                    // from another ID/name identity via the fallback below.
                    return hiddenUuidMatches == 1;
                }
            }
            int newIdNameMatches = 0;
            for (const NvApp& row : newList) {
                if (row.id == app.id && row.name == app.name) {
                    newIdNameMatches++;
                }
            }
            if (newIdNameMatches != 1 ||
                    m_VerifiedCatalogIdNameCounts.value(idNameKey(app.id, app.name)) != 1) {
                return false;
            }
            int hiddenIdNameMatches = 0;
            const NvApp* hiddenMatch = nullptr;
            for (const NvApp& hidden : m_VerifiedHiddenApps) {
                if (hidden.id == app.id && hidden.name == app.name) {
                    hiddenIdNameMatches++;
                    hiddenMatch = &hidden;
                }
            }
            if (hiddenIdNameMatches != 1) {
                return false;
            }
            if (app.uuid.isEmpty() && !hiddenMatch->uuid.isEmpty()) {
                // A UUID-less incoming row may match by ID/name only when the
                // verified hidden row's UUID is genuinely absent from this
                // catalog, not merely moved to another row.
                for (const NvApp& row : newList) {
                    if (!row.uuid.isEmpty() && row.uuid == hiddenMatch->uuid) {
                        return false;
                    }
                }
            }
            return app.uuid.isEmpty() || hiddenMatch->uuid.isEmpty() ||
                    app.uuid == hiddenMatch->uuid;
        };
        for (NvApp& app : newList) {
            if (!app.hidden && matchesVerifiedHidden(app)) {
                app.hidden = true;
            }
        }
    }
    m_AllApps = newList;
    m_AllAppsComplete = appListComplete;
    if (appListComplete && m_ComputerManager != nullptr && m_Computer != nullptr) {
        m_ComputerManager->publishHiddenPresentationStateForHost(m_Computer);
    }

    QHash<QString, int> uuidCounts;
    QHash<int, int> idCounts;
    for (const NvApp& app : newList) {
        if (!app.uuid.isEmpty()) {
            uuidCounts[app.uuid]++;
        }
        idCounts[app.id]++;
    }

    // Drop keep-visible exceptions only for authoritative complete catalogs.
    // Filtered catalogs may omit records or clear hidden flags, so pruning
    // here would discard an explicit user hide exception before a complete
    // refresh restores the row. Explicit unhide clears the exception in
    // setAppHidden().
    if (appListComplete) {
        QVector<KeptVisibleHiddenApp> keptExceptions;
        for (KeptVisibleHiddenApp identity : m_KeptVisibleHiddenApps) {
            int matchedIndex = -1;
            if (matchKeptVisibleHiddenApp(identity, newList, uuidCounts, idCounts,
                                          &matchedIndex) &&
                    newList.at(matchedIndex).hidden) {
                keptExceptions.append(identity);
            }
        }
        m_KeptVisibleHiddenApps = keptExceptions;
    }

    QVector<NvApp> newVisibleList = getVisibleApps(newList);

    if (appListComplete) {
        // Adopt incoming full-catalog identity counts only after visibility
        // exception matching has compared incoming uniqueness against the
        // previous verified full-catalog counts.
        m_VerifiedHiddenApps.clear();
        m_VerifiedCatalogUuidCounts.clear();
        m_VerifiedCatalogIdNameCounts.clear();
        for (const NvApp& app : newList) {
            if (!app.uuid.isEmpty()) {
                m_VerifiedCatalogUuidCounts[app.uuid]++;
            }
            m_VerifiedCatalogIdNameCounts[idNameKey(app.id, app.name)]++;
            if (app.hidden) {
                m_VerifiedHiddenApps.append(app);
            }
        }
    }

    const int oldCount = m_VisibleApps.size();
    const int newCount = newVisibleList.size();
    QVector<int> oldToNew(oldCount, -1);
    QVector<int> newToOld(newCount, -1);

    QHash<QString, int> oldUuidCounts;
    QHash<QString, int> newUuidCounts;
    for (const NvApp& app : m_VisibleApps) {
        if (!app.uuid.isEmpty()) {
            oldUuidCounts[app.uuid]++;
        }
    }
    for (const NvApp& app : newVisibleList) {
        if (!app.uuid.isEmpty()) {
            newUuidCounts[app.uuid]++;
        }
    }

    auto uuidsCompatible = [&](const NvApp& oldApp, const NvApp& newApp) {
        if (!oldApp.uuid.isEmpty() && !newApp.uuid.isEmpty()) {
            return oldApp.uuid == newApp.uuid;
        }
        if (!oldApp.uuid.isEmpty()) {
            // A missing UUID is only the same identity if that UUID did not
            // move to another new row.
            return newUuidCounts.value(oldApp.uuid) == 0;
        }
        return true;
    };
    auto matchRows = [&](int oldIndex, int newIndex) {
        oldToNew[oldIndex] = newIndex;
        newToOld[newIndex] = oldIndex;
    };

    // Match unique UUIDs first so duplicate numeric IDs (Apollo) and apps
    // whose numeric ID moved keep their own rows.
    for (int i = 0; i < oldCount; i++) {
        const QString& uuid = m_VisibleApps.at(i).uuid;
        if (uuid.isEmpty() || oldUuidCounts.value(uuid) != 1 ||
                newUuidCounts.value(uuid) != 1) {
            continue;
        }
        for (int j = 0; j < newCount; j++) {
            if (newToOld[j] < 0 && newVisibleList.at(j).uuid == uuid) {
                matchRows(i, j);
                break;
            }
        }
    }

    // Match remaining rows by unique numeric ID when UUIDs do not conflict.
    {
        QHash<int, int> remainingOldIds;
        QHash<int, int> remainingNewIds;
        for (int i = 0; i < oldCount; i++) {
            if (oldToNew[i] < 0) {
                remainingOldIds[m_VisibleApps.at(i).id]++;
            }
        }
        for (int j = 0; j < newCount; j++) {
            if (newToOld[j] < 0) {
                remainingNewIds[newVisibleList.at(j).id]++;
            }
        }
        for (int i = 0; i < oldCount; i++) {
            if (oldToNew[i] >= 0) {
                continue;
            }
            const NvApp& oldApp = m_VisibleApps.at(i);
            if (oldApp.id == 0 || remainingOldIds.value(oldApp.id) != 1 ||
                    remainingNewIds.value(oldApp.id) != 1) {
                continue;
            }
            for (int j = 0; j < newCount; j++) {
                if (newToOld[j] >= 0 ||
                        newVisibleList.at(j).id != oldApp.id) {
                    continue;
                }
                if (uuidsCompatible(oldApp, newVisibleList.at(j))) {
                    matchRows(i, j);
                }
                break;
            }
        }
    }

    // Preserve distinct duplicate-ID rows by matching remaining same-name
    // entries, then same-ID entries, requiring compatible UUID identity.
    for (int i = 0; i < oldCount; i++) {
        if (oldToNew[i] >= 0) {
            continue;
        }
        const NvApp& oldApp = m_VisibleApps.at(i);
        for (int j = 0; j < newCount; j++) {
            if (newToOld[j] >= 0) {
                continue;
            }
            const NvApp& newApp = newVisibleList.at(j);
            if (oldApp.id == newApp.id && oldApp.name == newApp.name &&
                    uuidsCompatible(oldApp, newApp)) {
                matchRows(i, j);
                break;
            }
        }
    }
    for (int i = 0; i < oldCount; i++) {
        if (oldToNew[i] >= 0) {
            continue;
        }
        const NvApp& oldApp = m_VisibleApps.at(i);
        for (int j = 0; j < newCount; j++) {
            if (newToOld[j] >= 0) {
                continue;
            }
            const NvApp& newApp = newVisibleList.at(j);
            if (oldApp.id == newApp.id && uuidsCompatible(oldApp, newApp)) {
                matchRows(i, j);
                break;
            }
        }
    }

    // Process removals first (backwards to keep indices valid)
    for (int i = oldCount - 1; i >= 0; i--) {
        if (oldToNew[i] < 0) {
            beginRemoveRows(QModelIndex(), i, i);
            m_VisibleApps.removeAt(i);
            endRemoveRows();
        }
    }

    // Update surviving matched rows in place
    int modelIndex = 0;
    for (int i = 0; i < oldCount; i++) {
        if (oldToNew[i] < 0) {
            continue;
        }
        const NvApp& newApp = newVisibleList.at(oldToNew[i]);
        if (m_VisibleApps.at(modelIndex) != newApp) {
            m_VisibleApps.replace(modelIndex, newApp);
            emit dataChanged(createIndex(modelIndex, 0), createIndex(modelIndex, 0));
        }
        modelIndex++;
    }

    // Reorder matched rows and insert additions so the model exactly matches
    // the authoritative visible list ordering.
    for (int pos = 0; pos < newCount; pos++) {
        if (pos < m_VisibleApps.size() && m_VisibleApps.at(pos) == newVisibleList.at(pos)) {
            continue;
        }
        int found = -1;
        for (int k = pos; k < m_VisibleApps.size(); k++) {
            if (m_VisibleApps.at(k) == newVisibleList.at(pos)) {
                found = k;
                break;
            }
        }
        if (found >= 0) {
            beginMoveRows(QModelIndex(), found, found, QModelIndex(), pos);
            NvApp moved = m_VisibleApps.at(found);
            m_VisibleApps.removeAt(found);
            m_VisibleApps.insert(pos, moved);
            endMoveRows();
        }
        else {
            beginInsertRows(QModelIndex(), pos, pos);
            m_VisibleApps.insert(pos, newVisibleList.at(pos));
            endInsertRows();
        }
    }

    Q_ASSERT(newVisibleList == m_VisibleApps);

    return !wasAppListComplete && appListComplete;
}

bool AppModel::setAppHidden(int appIndex, bool hidden)
{
    Q_ASSERT(appIndex < m_VisibleApps.count());
    const NvApp selectedApp = m_VisibleApps.at(appIndex);
    const int selectedId = selectedApp.id;
    const QString selectedUuid = selectedApp.uuid;
    QHash<QString, int> originalUuidCounts;
    for (const NvApp& app : m_AllApps) {
        if (!app.uuid.isEmpty()) {
            originalUuidCounts[app.uuid]++;
        }
    }

    {
        QWriteLocker lock(&m_Computer->lock);

        const LiveAppResolution resolution = resolveLiveAppForSelection(
                    selectedApp, m_Computer->appList, &originalUuidCounts);
        if (resolution.index < 0 && resolution.conflict) {
            // A stale row may update a retained entry by unique identity when
            // no live row is present, but never an ambiguous or conflicting
            // selection.
            qWarning() << "Refusing to update hidden state for unverified app selection:" << selectedId;
            return false;
        }

        const bool liveAppPresent = resolution.index >= 0;
        int effectiveId = selectedId;
        QString effectiveUuid = selectedUuid;
        if (liveAppPresent) {
            const NvApp& liveApp = m_Computer->appList.at(resolution.index);
            effectiveId = liveApp.id;
            // Preserve a known selected UUID if the live catalog omitted it;
            // resolveLiveAppForSelection previously rejected conflicting ones.
            if (!liveApp.uuid.isEmpty()) {
                effectiveUuid = liveApp.uuid;
            }
        }

        if (!m_Computer->setRetainedHiddenPreference(effectiveId, effectiveUuid, hidden, liveAppPresent)) {
            return false;
        }

        auto countLiveUuid = [&](const QString& uuid) {
            int count = 0;
            if (!uuid.isEmpty()) {
                for (const NvApp& app : m_Computer->appList) {
                    if (!app.uuid.isEmpty() && app.uuid == uuid) {
                        count++;
                    }
                }
            }
            return count;
        };
        auto countLiveId = [&](int id) {
            int count = 0;
            if (id != 0) {
                for (const NvApp& app : m_Computer->appList) {
                    if (app.id == id) {
                        count++;
                    }
                }
            }
            return count;
        };
        const int effectiveUuidCount = countLiveUuid(effectiveUuid);
        const bool effectiveUuidUnique = effectiveUuidCount == 1;
        const bool selectedUuidUnique = countLiveUuid(selectedUuid) == 1;
        const bool effectiveIdUnique = countLiveId(effectiveId) == 1;
        const bool selectedIdUnique = countLiveId(selectedId) == 1;
        auto uuidCompatible = [&](const QString& exceptionUuid) {
            if (exceptionUuid.isEmpty()) {
                return true;
            }
            if (effectiveUuid.isEmpty()) {
                // A UUID-less target may inherit a stale numeric binding only
                // when the exception's known UUID no longer belongs to any
                // live row; never delete another app's exception by ID reuse.
                return countLiveUuid(exceptionUuid) == 0;
            }
            if (exceptionUuid == effectiveUuid || exceptionUuid == selectedUuid) {
                // Cleanup for the target row's own exception, whether its
                // UUID is unique or duplicated in the live catalog.
                return true;
            }
            if (countLiveUuid(exceptionUuid) > 0) {
                // The exception UUID still belongs to another live row; do not
                // remove it merely because a numeric ID was reused.
                return false;
            }
            // When the target UUID is not unique in the live catalog, identity
            // is established by the app's unique numeric ID instead.
            return !effectiveUuidUnique && !selectedUuidUnique;
        };
        auto idMatchesSelectedApp = [&](int exceptionId) {
            if (exceptionId == 0) {
                return false;
            }
            return (exceptionId == effectiveId && effectiveIdUnique) ||
                    (exceptionId == selectedId && selectedIdUnique);
        };

        if (hidden) {
            // Prefer a unique UUID so the row follows the same app if a later
            // complete catalog changes its numeric ID. Keep a UUID that is
            // absent from the current catalog so it can match when it returns;
            // drop it only when multiple live rows share it.
            QString keptUuid = effectiveUuidCount > 1 ? QString() : effectiveUuid;

            for (int i = m_KeptVisibleHiddenApps.size() - 1; i >= 0; i--) {
                const KeptVisibleHiddenApp& identity = m_KeptVisibleHiddenApps.at(i);
                bool matches = false;
                if (!keptUuid.isEmpty() && !identity.uuid.isEmpty() &&
                        identity.uuid == keptUuid) {
                    matches = true;
                }
                if (selectedUuidUnique && !identity.uuid.isEmpty() &&
                        identity.uuid == selectedUuid) {
                    matches = true;
                }
                if (!matches && idMatchesSelectedApp(identity.lastId) &&
                        uuidCompatible(identity.uuid)) {
                    matches = true;
                }
                if (matches) {
                    m_KeptVisibleHiddenApps.removeAt(i);
                }
            }

            KeptVisibleHiddenApp identity;
            identity.uuid = keptUuid;
            identity.lastId = effectiveId;
            m_KeptVisibleHiddenApps.append(identity);
        }
        else {
            for (int i = m_KeptVisibleHiddenApps.size() - 1; i >= 0; i--) {
                const KeptVisibleHiddenApp& identity = m_KeptVisibleHiddenApps.at(i);
                bool matches = false;
                if (effectiveUuidUnique && !identity.uuid.isEmpty() &&
                        identity.uuid == effectiveUuid) {
                    matches = true;
                }
                if (selectedUuidUnique && !identity.uuid.isEmpty() &&
                        identity.uuid == selectedUuid) {
                    matches = true;
                }
                if (!matches && idMatchesSelectedApp(identity.lastId) &&
                        uuidCompatible(identity.uuid)) {
                    matches = true;
                }
                if (matches) {
                    m_KeptVisibleHiddenApps.removeAt(i);
                }
            }
        }

        if (liveAppPresent) {
            NvApp& app = m_Computer->appList[resolution.index];
            app.hidden = hidden;
            app.hiddenEdited = true;
            if (m_ComputerManager != nullptr) {
                // Publish immediately while the write lock is still held so an
                // incomplete poll cannot observe stale presentation history.
                m_ComputerManager->publishHiddenPresentationStateForLockedHost(m_Computer);
            }
        }
    }

    m_ComputerManager->clientSideAttributeUpdated(m_Computer);
    return true;
}

bool AppModel::setAppDirectLaunch(int appIndex, bool directLaunch)
{
    Q_ASSERT(appIndex < m_VisibleApps.count());
    const NvApp selectedApp = m_VisibleApps.at(appIndex);
    const int selectedId = selectedApp.id;
    const QString selectedUuid = selectedApp.uuid;
    QHash<QString, int> originalUuidCounts;
    for (const NvApp& app : m_AllApps) {
        if (!app.uuid.isEmpty()) {
            originalUuidCounts[app.uuid]++;
        }
    }

    {
        QWriteLocker lock(&m_Computer->lock);

        const LiveAppResolution resolution = resolveLiveAppForSelection(
                    selectedApp, m_Computer->appList, &originalUuidCounts);
        if (resolution.index < 0 && (directLaunch || resolution.conflict)) {
            // An opt-in must be backed by a verified current live row, and a
            // conflicting or ambiguous selection must never rewrite state.
            qWarning() << "Refusing to update direct launch for unverified app selection:" << selectedId;
            return false;
        }

        const bool liveAppPresent = resolution.index >= 0;
        int effectiveId = selectedId;
        QString effectiveUuid = selectedUuid;
        if (liveAppPresent) {
            const NvApp& liveApp = m_Computer->appList.at(resolution.index);
            effectiveId = liveApp.id;
            // Preserve a known selected UUID if the live catalog omitted it;
            // resolveLiveAppForSelection previously rejected conflicting ones.
            if (!liveApp.uuid.isEmpty()) {
                effectiveUuid = liveApp.uuid;
            }
        }

        if (!m_Computer->setRetainedDirectLaunchPreference(effectiveId, effectiveUuid, directLaunch, liveAppPresent)) {
            return false;
        }

        if (liveAppPresent) {
            if (directLaunch) {
                for (int i = 0; i < m_Computer->appList.size(); i++) {
                    m_Computer->appList[i].directLaunch = i == resolution.index;
                }
            }
            else {
                m_Computer->appList[resolution.index].directLaunch = false;
            }
            m_Computer->appList[resolution.index].directLaunchEdited = true;
        }
        else if (directLaunch) {
            // A retained-only selection has no live row to arm, so ensure no
            // live row remains armed from a previous selection.
            for (NvApp& app : m_Computer->appList) {
                app.directLaunch = false;
            }
        }
    }

    m_ComputerManager->clientSideAttributeUpdated(m_Computer);
    return true;
}

void AppModel::handleComputerStateChanged(NvComputer* computer)
{
    // Ignore updates for computers that aren't ours
    if (computer != m_Computer) {
        return;
    }

    // If the computer has gone offline or we've been unpaired,
    // signal the UI so we can go back to the PC view.
    if (m_Computer->state == NvComputer::CS_OFFLINE ||
            m_Computer->pairState == NvComputer::PS_NOT_PAIRED) {
        emit computerLost();
        return;
    }

    // First, process additions/removals from the app list. This
    // is required because the new game may now be running, so
    // we can't check that first.
    bool appListComplete = false;
    int runningAppId = 0;
    QVector<NvApp> appList = computer->snapshotAppList(&appListComplete, &runningAppId);
    bool verificationCompleted = false;
    bool sharedHistoryChanged = false;
    if (!appListComplete && m_ComputerManager != nullptr && m_Computer != nullptr) {
        const HiddenPresentationState shared =
                m_ComputerManager->getHiddenPresentationState(m_Computer->uuid);
        sharedHistoryChanged =
                shared.verifiedHiddenApps != m_VerifiedHiddenApps ||
                shared.catalogUuidCounts != m_VerifiedCatalogUuidCounts ||
                shared.catalogIdNameCounts != m_VerifiedCatalogIdNameCounts;
    }
    if (appList != m_AllApps ||
            appListComplete != m_AllAppsComplete ||
            sharedHistoryChanged) {
        verificationCompleted = updateAppList(appList, appListComplete);
    }

    // Process changes to the active app before notifying the view that the
    // catalog is now verifiable, so Direct Launch observes the new running app.
    if (runningAppId != m_CurrentGameId) {
        // First, invalidate the running state of newly running game
        for (int i = 0; i < m_VisibleApps.count(); i++) {
            if (m_VisibleApps[i].id == runningAppId) {
                emit dataChanged(createIndex(i, 0),
                                 createIndex(i, 0),
                                 QVector<int>() << RunningRole);
            }
        }

        // Next, invalidate the running state of the old game (if it exists)
        if (m_CurrentGameId != 0) {
            for (int i = 0; i < m_VisibleApps.count(); i++) {
                if (m_VisibleApps[i].id == m_CurrentGameId) {
                    emit dataChanged(createIndex(i, 0),
                                     createIndex(i, 0),
                                     QVector<int>() << RunningRole);
                }
            }
        }

        // Now update our internal state
        m_CurrentGameId = runningAppId;
    }

    if (verificationCompleted || (m_DirectLaunchPending && appListComplete)) {
        m_DirectLaunchPending = false;
        emit appListVerificationCompleted();
    }
}

void AppModel::handleBoxArtLoaded(NvComputer* computer, NvApp app, QUrl /* image */)
{
    Q_ASSERT(computer == m_Computer);

    int index = m_VisibleApps.indexOf(app);

    // Make sure we're not delivering a callback to an app that's already been removed
    if (index >= 0) {
        // Let our view know the box art data has changed for this app
        emit dataChanged(createIndex(index, 0),
                         createIndex(index, 0),
                         QVector<int>() << BoxArtRole);
    }
    else {
        qWarning() << "App not found for box art callback:" << app.name;
    }
}
