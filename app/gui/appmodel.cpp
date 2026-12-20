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
LiveAppResolution resolveLiveAppForSelection(const NvApp& selected, const QVector<NvApp>& liveApps)
{
    LiveAppResolution resolution;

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
            resolution.index = uuidMatchIndex;
            return resolution;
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

    // Ambiguous numeric IDs or duplicate selected UUIDs cannot be verified.
    if (idMatches > 1 || (idMatches == 0 && uuidMatches > 1)) {
        resolution.conflict = true;
    }
    return resolution;
}

} // namespace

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
    m_CurrentGameId = m_Computer->currentGameId;
    m_ShowHiddenGames = showHiddenGames;

    bool appListComplete = false;
    QVector<NvApp> appList = m_Computer->snapshotAppList(&appListComplete);
    updateAppList(appList, appListComplete);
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

Session* AppModel::createSessionForApp(int appIndex)
{
    Q_ASSERT(appIndex < m_VisibleApps.count());
    NvApp app = m_VisibleApps.at(appIndex);

    return new Session(m_Computer, app);
}

int AppModel::getDirectLaunchAppIndex()
{
    // Cached rows may still carry directLaunch flags while a filtered or
    // incomplete catalog is displayed. Only an authoritative complete catalog
    // may select an automatic launch target.
    if (!m_AllAppsComplete) {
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

    return names;
}

void AppModel::quitRunningApp()
{
    m_ComputerManager->quitRunningApp(m_Computer);
}

bool AppModel::isAppKeptVisibleWhileHidden(const NvApp& app,
                                           const QHash<QString, int>& uuidCounts,
                                           const QHash<int, int>& idCounts)
{
    if (!app.hidden) {
        return false;
    }

    const bool uuidUnique = !app.uuid.isEmpty() && uuidCounts.value(app.uuid) == 1;
    if (uuidUnique && m_KeptVisibleHiddenAppUuids.contains(app.uuid)) {
        return true;
    }

    // Fall back to numeric identity only when no unique UUID identifies this
    // row, and only for an unambiguous numeric ID.
    return !uuidUnique && idCounts.value(app.id) == 1 &&
            m_KeptVisibleHiddenAppIds.contains(app.id);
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

    QVector<NvApp> visibleApps;

    for (const NvApp& app : appList) {
        // Keep a hidden app visible only when the user just hid it in the
        // current grid. This allows them to easily uncheck the "Hide App"
        // checkbox if they checked it by mistake, without keeping rows that a
        // restored catalog marks hidden.
        if (m_ShowHiddenGames || !app.hidden ||
                isAppKeptVisibleWhileHidden(app, uuidCounts, idCounts)) {
            visibleApps.append(app);
        }
    }

    return visibleApps;
}

void AppModel::updateAppList(QVector<NvApp> newList, bool appListComplete)
{
    m_AllApps = newList;
    m_AllAppsComplete = appListComplete;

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
        QSet<QString> keptHiddenUuids;
        QSet<int> keptHiddenIds;
        for (const NvApp& app : newList) {
            if (!app.hidden) {
                continue;
            }

            const bool uuidUnique = !app.uuid.isEmpty() &&
                    uuidCounts.value(app.uuid) == 1;
            if (uuidUnique && m_KeptVisibleHiddenAppUuids.contains(app.uuid)) {
                keptHiddenUuids.insert(app.uuid);
            }
            else if (!uuidUnique && idCounts.value(app.id) == 1 &&
                     m_KeptVisibleHiddenAppIds.contains(app.id)) {
                keptHiddenIds.insert(app.id);
            }
        }
        m_KeptVisibleHiddenAppUuids = keptHiddenUuids;
        m_KeptVisibleHiddenAppIds = keptHiddenIds;
    }

    QVector<NvApp> newVisibleList = getVisibleApps(newList);

    // Process removals and updates first
    for (int i = 0; i < m_VisibleApps.count(); i++) {
        const NvApp& existingApp = m_VisibleApps.at(i);

        bool found = false;
        for (const NvApp& newApp : newVisibleList) {
            if (existingApp.id == newApp.id) {
                // If the data changed, update it in our list
                if (existingApp != newApp) {
                    m_VisibleApps.replace(i, newApp);
                    emit dataChanged(createIndex(i, 0), createIndex(i, 0));
                }

                found = true;
                break;
            }
        }

        if (!found) {
            beginRemoveRows(QModelIndex(), i, i);
            m_VisibleApps.removeAt(i);
            endRemoveRows();
            i--;
        }
    }

    // Process additions now
    for (const NvApp& newApp : newVisibleList) {
        int insertionIndex = m_VisibleApps.size();
        bool found = false;

        for (int i = 0; i < m_VisibleApps.count(); i++) {
            const NvApp& existingApp = m_VisibleApps.at(i);

            if (existingApp.id == newApp.id) {
                found = true;
                break;
            }
            else if (existingApp.name.toLower() > newApp.name.toLower()) {
                insertionIndex = i;
                break;
            }
        }

        if (!found) {
            beginInsertRows(QModelIndex(), insertionIndex, insertionIndex);
            m_VisibleApps.insert(insertionIndex, newApp);
            endInsertRows();
        }
    }

    Q_ASSERT(newVisibleList == m_VisibleApps);
}

bool AppModel::setAppHidden(int appIndex, bool hidden)
{
    Q_ASSERT(appIndex < m_VisibleApps.count());
    const NvApp selectedApp = m_VisibleApps.at(appIndex);
    const int selectedId = selectedApp.id;
    const QString selectedUuid = selectedApp.uuid;

    {
        QWriteLocker lock(&m_Computer->lock);

        const LiveAppResolution resolution = resolveLiveAppForSelection(selectedApp, m_Computer->appList);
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

        if (hidden) {
            int uuidCount = 0;
            if (!effectiveUuid.isEmpty()) {
                for (const NvApp& app : m_Computer->appList) {
                    if (!app.uuid.isEmpty() && app.uuid == effectiveUuid) {
                        uuidCount++;
                    }
                }
            }

            // Prefer a unique UUID so the row follows the same app if a later
            // complete catalog changes its numeric ID. Only rows without a
            // unique UUID fall back to the numeric ID.
            if (!effectiveUuid.isEmpty() && uuidCount <= 1) {
                m_KeptVisibleHiddenAppUuids.insert(effectiveUuid);
                m_KeptVisibleHiddenAppIds.remove(effectiveId);
                m_KeptVisibleHiddenAppIds.remove(selectedId);
            }
            else {
                m_KeptVisibleHiddenAppIds.insert(effectiveId);
            }
        }
        else {
            if (!effectiveUuid.isEmpty()) {
                m_KeptVisibleHiddenAppUuids.remove(effectiveUuid);
            }
            if (!selectedUuid.isEmpty()) {
                m_KeptVisibleHiddenAppUuids.remove(selectedUuid);
            }
            m_KeptVisibleHiddenAppIds.remove(effectiveId);
            m_KeptVisibleHiddenAppIds.remove(selectedId);
        }

        if (liveAppPresent) {
            NvApp& app = m_Computer->appList[resolution.index];
            app.hidden = hidden;
            app.hiddenEdited = true;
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

    {
        QWriteLocker lock(&m_Computer->lock);

        const LiveAppResolution resolution = resolveLiveAppForSelection(selectedApp, m_Computer->appList);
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
    QVector<NvApp> appList = computer->snapshotAppList(&appListComplete);
    if (appList != m_AllApps ||
            appListComplete != m_AllAppsComplete) {
        updateAppList(appList, appListComplete);
    }

    // Finally, process changes to the active app
    if (computer->currentGameId != m_CurrentGameId) {
        // First, invalidate the running state of newly running game
        for (int i = 0; i < m_VisibleApps.count(); i++) {
            if (m_VisibleApps[i].id == computer->currentGameId) {
                emit dataChanged(createIndex(i, 0),
                                 createIndex(i, 0),
                                 QVector<int>() << RunningRole);
                break;
            }
        }

        // Next, invalidate the running state of the old game (if it exists)
        if (m_CurrentGameId != 0) {
            for (int i = 0; i < m_VisibleApps.count(); i++) {
                if (m_VisibleApps[i].id == m_CurrentGameId) {
                    emit dataChanged(createIndex(i, 0),
                                     createIndex(i, 0),
                                     QVector<int>() << RunningRole);
                    break;
                }
            }
        }

        // Now update our internal state
        m_CurrentGameId = m_Computer->currentGameId;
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
