#pragma once

#include "backend/boxartmanager.h"
#include "backend/computermanager.h"
#include "streaming/session.h"

#include <QAbstractListModel>
#include <QHash>
#include <QSet>

class AppModel : public QAbstractListModel
{
    Q_OBJECT

    enum Roles
    {
        NameRole = Qt::UserRole,
        RunningRole,
        BoxArtRole,
        HiddenRole,
        AppIdRole,
        DirectLaunchRole,
        AppCollectorGameRole,
        AppUuidRole,
    };

public:
    explicit AppModel(QObject *parent = nullptr);

    static void setShuttingDown(bool shuttingDown);

    Q_INVOKABLE bool isShuttingDown() const;

    // Must be called before any QAbstractListModel functions
    Q_INVOKABLE void initialize(ComputerManager* computerManager, int computerIndex, bool showHiddenGames);

    Q_INVOKABLE Session* createSessionForApp(int appIndex, bool automaticDirectLaunch = false);

    Q_INVOKABLE Session* createSessionForAppIdentity(int appId, QString appUuid, QString appName);

    Q_INVOKABLE int getDirectLaunchAppIndex();

    Q_INVOKABLE bool isAppListComplete() const;

    Q_INVOKABLE int getRunningAppId();

    Q_INVOKABLE QString getRunningAppName();

    Q_INVOKABLE QString getRunningAppUuid();

    Q_INVOKABLE bool isRunningAppIdentity(int appId, QString appUuid, QString appName) const;

    Q_INVOKABLE bool canQuitRunningApp(int appId, QString appUuid, QString appName) const;

    Q_INVOKABLE int quitRunningApp(int expectedAppId);

    Q_INVOKABLE int quitRunningAppForSwitch(int expectedAppId, QString expectedRunningAppUuid, QString expectedRunningAppName);

    Q_INVOKABLE Session* reacquireSessionForAppIdentity(int appId, QString appUuid, QString appName);

    Q_INVOKABLE bool setAppHidden(int appIndex, bool hidden);

    Q_INVOKABLE bool setAppDirectLaunch(int appIndex, bool directLaunch);

    QVariant data(const QModelIndex &index, int role) const override;

    int rowCount(const QModelIndex &parent) const override;

    virtual QHash<int, QByteArray> roleNames() const override;

private slots:
    void handleComputerStateChanged(NvComputer* computer);

    void handleBoxArtLoaded(NvComputer* computer, NvApp app, QUrl image);

signals:
    void computerLost();
    void appListVerificationCompleted();

private:
    struct KeptVisibleHiddenApp
    {
        QString uuid;
        int lastId = 0;
    };

    bool updateAppList(QVector<NvApp> newList, bool appListComplete);

    Session* createVerifiedSession(const NvApp& selectedApp, bool allowDifferentRunningApp = false,
                                   bool* catalogSnapshotMismatch = nullptr,
                                   quint64* catalogGenerationOut = nullptr,
                                   bool automaticDirectLaunch = false);

    QVector<NvApp> getVisibleApps(const QVector<NvApp>& appList);

    bool matchKeptVisibleHiddenApp(KeptVisibleHiddenApp& identity,
                                   const QVector<NvApp>& appList,
                                   const QHash<QString, int>& uuidCounts,
                                   const QHash<int, int>& idCounts,
                                   int* matchedRowIndex) const;

    NvComputer* m_Computer;
    BoxArtManager m_BoxArtManager;
    ComputerManager* m_ComputerManager;
    QVector<NvApp> m_VisibleApps, m_AllApps;
    QVector<NvApp> m_VerifiedHiddenApps;
    QHash<QString, int> m_VerifiedCatalogUuidCounts;
    QHash<QString, int> m_VerifiedCatalogIdNameCounts;
    QVector<KeptVisibleHiddenApp> m_KeptVisibleHiddenApps;
    int m_CurrentGameId;
    bool m_ShowHiddenGames;
    bool m_AllAppsComplete = false;
    bool m_DirectLaunchPending = false;
    bool m_HasReplacementAuthorization = false;
    int m_ReplacementAppId = 0;
    QString m_ReplacementAppUuid;
    QString m_ReplacementAppName;
    quint64 m_ReplacementCatalogGeneration = 0;
};
