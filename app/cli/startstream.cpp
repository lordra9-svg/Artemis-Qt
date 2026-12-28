#include "startstream.h"
#include "backend/computermanager.h"
#include "backend/computerseeker.h"
#include "backend/nvhttp.h"
#include "streaming/session.h"

#include <QCoreApplication>
#include <QTimer>

#define COMPUTER_SEEK_TIMEOUT 30000
#define APP_SEEK_TIMEOUT 10000

namespace CliStartStream
{

enum State {
    StateInit,
    StateSeekComputer,
    StateSeekApp,
    StateStartSession,
    StateFailure,
};

class Event
{
public:
    enum Type {
        AppQuitCompleted,
        AppQuitRequested,
        ComputerFound,
        ComputerUpdated,
        Executed,
        Timedout,
    };

    Event(Type type)
        : type(type), computerManager(nullptr), computer(nullptr) {}

    Type type;
    ComputerManager *computerManager;
    NvComputer *computer;
    QString errorMessage;
};

class LauncherPrivate
{
    Q_DECLARE_PUBLIC(Launcher)

public:
    LauncherPrivate(Launcher *q) : q_ptr(q) {}

    void handleEvent(Event event)
    {
        Q_Q(Launcher);
        Session* session;
        NvApp app;

        if (m_FetchInFlight && event.type == Event::ComputerUpdated) {
            // A nested event loop from getAppList() must not re-enter the
            // catalog selection attempt.
            return;
        }

        switch (event.type) {
        // Occurs when CliStartStreamSegue becomes visible and the UI calls launcher's execute()
        case Event::Executed:
            if (m_State == StateInit) {
                setState(StateSeekComputer);
                m_ComputerManager = event.computerManager;

                m_ComputerSeeker = new ComputerSeeker(m_ComputerManager, m_ComputerName, q);
                q->connect(m_ComputerSeeker, &ComputerSeeker::computerFound,
                           q, &Launcher::onComputerFound);
                q->connect(m_ComputerSeeker, &ComputerSeeker::errorTimeout,
                           q, &Launcher::onTimeout);
                m_ComputerSeeker->start(COMPUTER_SEEK_TIMEOUT);

                q->connect(m_ComputerManager, &ComputerManager::computerStateChanged,
                           q, &Launcher::onComputerUpdated);
                q->connect(m_ComputerManager, &ComputerManager::quitAppCompleted,
                           q, &Launcher::onQuitAppCompleted);

                emit q->searchingComputer();
            }
            break;
        // Occurs when searched computer is found
        case Event::ComputerFound:
            if (m_State == StateSeekComputer) {
                if (event.computer->pairState == NvComputer::PS_PAIRED) {
                    setState(StateSeekApp);
                    m_Computer = event.computer;
                    m_TimeoutTimer->start(APP_SEEK_TIMEOUT);
                    emit q->searchingApp();
                } else {
                    setState(StateFailure);
                    QString msg = QObject::tr("Computer %1 has not been paired. "
                                              "Please open Moonlight to pair before streaming.")
                            .arg(event.computer->name);
                    emit q->failed(msg);
                }
            }
            break;
        // Occurs when a computer is updated
        case Event::ComputerUpdated:
            if (m_State == StateSeekApp) {
                if (m_AwaitingQuitCompletion || m_FetchInFlight) {
                    return;
                }

                bool appListComplete = false;
                quint64 catalogGeneration = 0;
                QVector<NvApp> appList = m_Computer->snapshotAppList(&appListComplete, nullptr,
                                                                     &catalogGeneration);
                const quint64 fetchBaselineGeneration = catalogGeneration;
                bool explicitlyFetched = false;
                int fetchedRunningAppId = -1;

                if (appListComplete && !appList.isEmpty() &&
                        !ComputerManager::isAppListAdmissible(appList, m_Computer->apolloVersion)) {
                    setState(StateFailure);
                    m_TimeoutTimer->stop();
                    emit q->failed(QObject::tr("Failed to retrieve a complete app list from PC"));
                    return;
                }

                if (!appListComplete) {
                    if (ComputerManager::isShuttingDown()) {
                        m_TimeoutTimer->stop();
                        setState(StateFailure);
                        return;
                    }
                    // Cached rows are display-only once ComputerManager has
                    // revoked catalog authority. ComputerSeeker stops async
                    // polling after discovery, so explicitly fetch an
                    // authoritative catalog instead of matching stale rows.
                    const quint64 attemptGeneration = m_StateGeneration;
                    QString fetchError;
                    bool fetchFailed = false;
                    bool fetchedComplete = false;
                    m_FetchInFlight = true;
                    try {
                        NvHTTP http{m_Computer};
                        appList = http.getAppList(&fetchedComplete);
                        if (fetchedComplete) {
                            // Polling stops after discovery and a direct
                            // catalog fetch does not update the cached
                            // currentGameId, so fetch the fresh running app
                            // id from the host too.
                            fetchedRunningAppId = http.getVerifiedRunningApp();
                        }
                    } catch (const std::exception& e) {
                        fetchFailed = true;
                        fetchError = QString::fromUtf8(e.what());
                    }
                    m_FetchInFlight = false;

                    if (!isAttemptCurrent(attemptGeneration)) {
                        // Timeout or another state transition superseded this
                        // attempt while getAppList() had a nested event loop.
                        return;
                    }

                    if (m_AwaitingQuitCompletion) {
                        // The user confirmed quitting the running app while the
                        // nested getAppList() loop was pumping events. Let the
                        // quit-completion event launch the retained selection.
                        return;
                    }

                    bool currentCatalogComplete = false;
                    quint64 currentCatalogGeneration = 0;
                    m_Computer->snapshotAppList(&currentCatalogComplete, nullptr,
                                                &currentCatalogGeneration);
                    if (currentCatalogGeneration != fetchBaselineGeneration) {
                        // The shared catalog changed while fetching (including
                        // a complete poll that arrived while in flight). Queue a
                        // fresh selection attempt even if this fetch failed or
                        // returned an inadmissible list.
                        scheduleSelectionRetry();
                        return;
                    }

                    if (fetchFailed) {
                        setState(StateFailure);
                        m_TimeoutTimer->stop();
                        if (!fetchError.isEmpty()) {
                            emit q->failed(QObject::tr("Failed to retrieve a complete app list from PC: %1")
                                           .arg(fetchError));
                        } else {
                            emit q->failed(QObject::tr("Failed to retrieve a complete app list from PC"));
                        }
                        return;
                    }

                    if (!fetchedComplete ||
                            !ComputerManager::isAppListAdmissible(appList, m_Computer->apolloVersion)) {
                        setState(StateFailure);
                        m_TimeoutTimer->stop();
                        emit q->failed(QObject::tr("Failed to retrieve a complete app list from PC"));
                        return;
                    }

                    explicitlyFetched = true;
                }

                int index;
                if (m_HasSelectedApp) {
                    index = getAppIndexByIdentity(appList, m_SelectedApp);
                    if (index < 0) {
                        setState(StateFailure);
                        m_TimeoutTimer->stop();
                        emit q->failed(QObject::tr("Failed to find application %1").arg(m_SelectedApp.name));
                        return;
                    }
                } else {
                    if (countAppNameMatches(appList) > 1) {
                        setState(StateFailure);
                        m_TimeoutTimer->stop();
                        emit q->failed(QObject::tr("Unable to launch %1 because multiple applications share its name").arg(m_AppName));
                        return;
                    }
                    index = getAppIndex(appList);
                    if (index < 0 && explicitlyFetched) {
                        setState(StateFailure);
                        m_TimeoutTimer->stop();
                        emit q->failed(QObject::tr("Failed to find application %1").arg(m_AppName));
                        return;
                    }
                }
                if (index >= 0 && !ComputerManager::isAppUniquelyAddressable(appList, index)) {
                    setState(StateFailure);
                    m_TimeoutTimer->stop();
                    emit q->failed(QObject::tr("Unable to launch %1 because multiple applications share its ID").arg(m_AppName));
                    return;
                }
                if (-1 != index) {
                    m_SelectionRetryCount = 0;
                    app = appList[index];
                    if (!m_HasSelectedApp) {
                        m_SelectedApp = app;
                        m_HasSelectedApp = true;
                    }
                    m_SelectedFromDirectFetch = explicitlyFetched;
                    m_SelectedCatalogGeneration = fetchBaselineGeneration;
                    m_TimeoutTimer->stop();
                    // Polling has stopped and a direct catalog fetch does not
                    // update the cached currentGameId, so use the freshly
                    // verified host running app id for the explicit fetch.
                    const int runningAppId = explicitlyFetched ? fetchedRunningAppId
                                                               : getCurrentGameId();
                    const bool selectedIsRunning = runningAppId != 0 && runningAppId == app.id;
                    if (selectedIsRunning && !isRunningAppUnambiguous(appList, runningAppId, index)) {
                        setState(StateFailure);
                        emit q->failed(QObject::tr("Unable to resume %1 because multiple applications share its ID").arg(app.name));
                        return;
                    }
                    if (runningAppId == 0 || selectedIsRunning) {
                        if (ComputerManager::isShuttingDown()) {
                            setState(StateFailure);
                            return;
                        }
                        setState(StateStartSession);
                        session = new Session(m_Computer, app, m_Preferences, selectedIsRunning,
                                              !m_SelectedFromDirectFetch,
                                              m_SelectedFromDirectFetch ? m_SelectedCatalogGeneration : 0);
                        emit q->sessionCreated(app.name, session);
                    } else {
                        const int runningIndex = getUniqueAppIndexForId(appList, runningAppId);
                        if (runningIndex < 0) {
                            setState(StateFailure);
                            emit q->failed(QObject::tr("Unable to quit the running application because its identity is ambiguous"));
                            return;
                        }
                        const NvApp& runningApp = appList.at(runningIndex);
                        m_QuitTargetAppId = runningAppId;
                        m_QuitTargetAppUuid = runningApp.uuid;
                        m_QuitTargetAppName = runningApp.name;
                        emit q->appQuitRequired(runningApp.name);
                    }
                }
            }
            break;
        // Occurs when there was another app running on computer and user accepted quit
        // confirmation dialog
        case Event::AppQuitRequested:
            if (m_State == StateSeekApp) {
                if (!m_AwaitingQuitCompletion) {
                    m_AwaitingQuitCompletion = true;
                    m_QuitRequestCompleted = false;
                    m_CompletedQuitRequestId = 0;
                    m_CompletedQuitError.clear();
                    m_QuitRequestId = m_ComputerManager->quitRunningApp(
                                m_Computer, m_QuitTargetAppId,
                                m_SelectedApp.id, m_SelectedApp.uuid, m_SelectedApp.name,
                                m_SelectedCatalogGeneration,
                                m_SelectedFromDirectFetch,
                                m_QuitTargetAppUuid, m_QuitTargetAppName);
                    if (m_QuitRequestId == 0) {
                        m_AwaitingQuitCompletion = false;
                        setState(StateFailure);
                        emit q->failed(QObject::tr("Quitting app failed, reason: the quit request could not be started"));
                        return;
                    }
                }
            }
            break;
        // Occurs when the previous app quit has been completed. Wait for this
        // terminal result before launching instead of acting on intermediate
        // published idle state while the quit worker is still pending.
        case Event::AppQuitCompleted:
            if (m_State == StateSeekApp) {
                if (!event.errorMessage.isEmpty()) {
                    m_AwaitingQuitCompletion = false;
                    setState(StateFailure);
                    if (!ComputerManager::isShuttingDown()) {
                        emit q->failed(QObject::tr("Quitting app failed, reason: %1").arg(event.errorMessage));
                    }
                } else if (m_AwaitingQuitCompletion) {
                    m_AwaitingQuitCompletion = false;
                    launchPostQuitSelectedApp();
                }
            }
            break;
        // Occurs when computer or app search timed out
        case Event::Timedout:
            if (m_State == StateSeekComputer) {
                setState(StateFailure);
                emit q->failed(QObject::tr("Failed to connect to %1").arg(m_ComputerName));
            }
            if (m_State == StateSeekApp) {
                setState(StateFailure);
                emit q->failed(QObject::tr("Failed to find application %1").arg(m_AppName));
            }
            break;
        }
    }

    void scheduleSelectionRetry()
    {
        Q_Q(Launcher);
        const int kMaxSelectionRetries = 5;
        if (++m_SelectionRetryCount > kMaxSelectionRetries) {
            m_SelectionRetryCount = 0;
            m_TimeoutTimer->stop();
            setState(StateFailure);
            emit q->failed(QObject::tr("Failed to retrieve a complete app list from PC"));
            return;
        }
        QTimer::singleShot(0, q, [this]() {
            if (m_State == StateSeekApp) {
                Event updated(Event::ComputerUpdated);
                handleEvent(updated);
            }
        });
    }

    bool carriedSelectionAuthorized() const
    {
        if (!m_HasSelectedApp) {
            return false;
        }
        bool appListComplete = false;
        quint64 catalogGeneration = 0;
        const QVector<NvApp> appList = m_Computer->snapshotAppList(
                    &appListComplete, nullptr, &catalogGeneration);
        if (m_SelectedFromDirectFetch && !appListComplete) {
            return catalogGeneration == m_SelectedCatalogGeneration;
        }
        if (!appListComplete) {
            return false;
        }
        if (appList.isEmpty() ||
                !ComputerManager::isAppListAdmissible(appList, m_Computer->apolloVersion)) {
            return false;
        }
        int idMatches = 0;
        int idUuidMatches = 0;
        int exactMatches = 0;
        for (const NvApp& candidate : appList) {
            if (candidate.id != m_SelectedApp.id) {
                continue;
            }
            idMatches++;
            if (candidate.uuid == m_SelectedApp.uuid) {
                idUuidMatches++;
                if (candidate.name == m_SelectedApp.name) {
                    exactMatches++;
                }
            }
        }
        const bool uniquelyAddressable = !m_SelectedApp.uuid.isEmpty()
                ? idUuidMatches == 1
                : idMatches == 1;
        return exactMatches == 1 && uniquelyAddressable;
    }

    void launchPostQuitSelectedApp()
    {
        Q_Q(Launcher);
        if (ComputerManager::isShuttingDown()) {
            m_TimeoutTimer->stop();
            setState(StateFailure);
            return;
        }
        if (m_State != StateSeekApp || !m_HasSelectedApp) {
            Event updated(Event::ComputerUpdated);
            handleEvent(updated);
            return;
        }

        int runningAppId = 0;
        NvComputer::ComputerState hostState = NvComputer::CS_UNKNOWN;
        NvComputer::PairState pairState = NvComputer::PS_UNKNOWN;
        {
            QReadLocker lock(&m_Computer->lock);
            runningAppId = m_Computer->currentGameId;
            hostState = m_Computer->state;
            pairState = m_Computer->pairState;
        }

        if (hostState != NvComputer::CS_ONLINE ||
                pairState != NvComputer::PS_PAIRED ||
                runningAppId != 0 ||
                !carriedSelectionAuthorized()) {
            // Host/running authority or carried replacement authorization
            // changed after quit; fall back to fresh selection/fetch and exact
            // identity verification automatically.
            Event updated(Event::ComputerUpdated);
            handleEvent(updated);
            return;
        }

        // The selected target was already verified before quit and the host
        // is now verified idle. Carry it into the launch without requiring a
        // second catalog fetch that could transiently fail.
        NvApp app = m_SelectedApp;
        m_TimeoutTimer->stop();
        setState(StateStartSession);
        Session* session = new Session(m_Computer, app, m_Preferences, false,
                                       !m_SelectedFromDirectFetch,
                                       m_SelectedFromDirectFetch ? m_SelectedCatalogGeneration : 0);
        emit q->sessionCreated(app.name, session);
    }

    void setState(State state)
    {
        if (m_State != state) {
            m_State = state;
            ++m_StateGeneration;
        }
    }

    bool isAttemptCurrent(quint64 generation) const
    {
        return m_State == StateSeekApp && m_StateGeneration == generation;
    }

    int getCurrentGameId() const
    {
        QReadLocker lock(&m_Computer->lock);
        return m_Computer->currentGameId;
    }

    int getUniqueAppIndexForId(const QVector<NvApp>& appList, int appId) const
    {
        if (appId == 0) {
            return -1;
        }

        int matches = 0;
        int matchIndex = -1;
        for (int i = 0; i < appList.length(); i++) {
            if (appList[i].id == appId) {
                matches++;
                matchIndex = i;
            }
        }
        return matches == 1 ? matchIndex : -1;
    }

    bool isRunningAppUnambiguous(const QVector<NvApp>& appList,
                                 int runningAppId,
                                 int selectedIndex) const
    {
        return getUniqueAppIndexForId(appList, runningAppId) == selectedIndex;
    }

    int countAppNameMatches(const QVector<NvApp>& appList) const
    {
        int matches = 0;
        for (const NvApp& app : appList) {
            if (app.name.toLower() == m_AppName.toLower()) {
                matches++;
            }
        }
        return matches;
    }

    int getAppIndex(const QVector<NvApp>& appList) const
    {
        for (int i = 0; i < appList.length(); i++) {
            if (appList[i].name.toLower() == m_AppName.toLower()) {
                return i;
            }
        }
        return -1;
    }

    int getAppIndexByIdentity(const QVector<NvApp>& appList, const NvApp& selected) const
    {
        int matchIndex = -1;
        int matches = 0;
        for (int i = 0; i < appList.length(); i++) {
            const NvApp& app = appList[i];
            if (app.id == selected.id && app.uuid == selected.uuid &&
                    app.name == selected.name) {
                matchIndex = i;
                matches++;
            }
        }
        return matches == 1 ? matchIndex : -1;
    }

    Launcher *q_ptr;
    QString m_ComputerName;
    QString m_AppName;
    StreamingPreferences *m_Preferences;
    ComputerManager *m_ComputerManager;
    ComputerSeeker *m_ComputerSeeker;
    NvComputer *m_Computer;
    State m_State;
    quint64 m_StateGeneration = 0;
    bool m_FetchInFlight = false;
    NvApp m_SelectedApp;
    bool m_HasSelectedApp = false;
    bool m_SelectedFromDirectFetch = false;
    quint64 m_SelectedCatalogGeneration = 0;
    bool m_AwaitingQuitCompletion = false;
    int m_SelectionRetryCount = 0;
    int m_QuitTargetAppId = 0;
    QString m_QuitTargetAppUuid;
    QString m_QuitTargetAppName;
    int m_QuitRequestId = 0;
    bool m_QuitRequestCompleted = false;
    int m_CompletedQuitRequestId = 0;
    QString m_CompletedQuitError;
    QTimer *m_TimeoutTimer;
};

Launcher::Launcher(QString computer, QString app,
                   StreamingPreferences* preferences, QObject *parent)
    : QObject(parent),
      m_DPtr(new LauncherPrivate(this))
{
    Q_D(Launcher);
    d->m_ComputerName = computer;
    d->m_AppName = app;
    d->m_Preferences = preferences;
    d->m_State = StateInit;
    d->m_TimeoutTimer = new QTimer(this);
    d->m_TimeoutTimer->setSingleShot(true);
    connect(d->m_TimeoutTimer, &QTimer::timeout,
            this, &Launcher::onTimeout);
}

Launcher::~Launcher()
{
}

void Launcher::execute(ComputerManager *manager)
{
    Q_D(Launcher);
    Event event(Event::Executed);
    event.computerManager = manager;
    d->handleEvent(event);
}

int Launcher::quitRunningApp()
{
    Q_D(Launcher);
    Event event(Event::AppQuitRequested);
    d->handleEvent(event);
    return d->m_QuitRequestId;
}

QVariantMap Launcher::getQuitResult(int requestId)
{
    Q_D(Launcher);
    QVariantMap result;
    if (d->m_QuitRequestCompleted && d->m_CompletedQuitRequestId == requestId) {
        result.insert(QStringLiteral("completed"), true);
        result.insert(QStringLiteral("hasError"), !d->m_CompletedQuitError.isEmpty());
        result.insert(QStringLiteral("error"), d->m_CompletedQuitError);
    }
    else {
        result.insert(QStringLiteral("completed"), false);
        result.insert(QStringLiteral("hasError"), false);
        result.insert(QStringLiteral("error"), QString());
    }
    return result;
}

bool Launcher::isExecuted() const
{
    Q_D(const Launcher);
    return d->m_State != StateInit;
}

void Launcher::onComputerFound(NvComputer *computer)
{
    Q_D(Launcher);
    Event event(Event::ComputerFound);
    event.computer = computer;
    d->handleEvent(event);
}

void Launcher::onComputerUpdated(NvComputer *computer)
{
    Q_D(Launcher);
    Event event(Event::ComputerUpdated);
    event.computer = computer;
    d->handleEvent(event);
}

void Launcher::onTimeout()
{
    Q_D(Launcher);
    Event event(Event::Timedout);
    d->handleEvent(event);
}

void Launcher::onQuitAppCompleted(int requestId, QVariant error)
{
    Q_D(Launcher);
    if (requestId != d->m_QuitRequestId || !d->m_AwaitingQuitCompletion) {
        return;
    }
    d->m_QuitRequestCompleted = true;
    d->m_CompletedQuitRequestId = requestId;
    d->m_CompletedQuitError = error.toString();
    Event event(Event::AppQuitCompleted);
    event.errorMessage = error.toString();
    d->handleEvent(event);
}

}
