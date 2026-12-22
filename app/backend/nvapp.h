#pragma once

#include <QSettings>

class NvApp
{
public:
    NvApp() {}
    explicit NvApp(QSettings& settings);

    bool operator==(const NvApp& other) const
    {
        return id == other.id &&
                name == other.name &&
                uuid == other.uuid &&
                hdrSupported == other.hdrSupported &&
                isAppCollectorGame == other.isAppCollectorGame &&
                hidden == other.hidden &&
                directLaunch == other.directLaunch &&
                directLaunchContinuityBroken == other.directLaunchContinuityBroken;
    }

    bool operator!=(const NvApp& other) const
    {
        return !operator==(other);
    }

    bool isInitialized()
    {
        return id != 0 && !name.isEmpty();
    }

    void
    serialize(QSettings& settings) const;

    int id = 0;
    QString name;
    QString uuid;
    bool hdrSupported = false;
    bool isAppCollectorGame = false;
    bool hidden = false;
    bool directLaunch = false;
    bool directLaunchContinuityBroken = false;

    // Transient (not serialized) markers recording explicit user edits on
    // live catalog rows, so refresh-applied defaults are never persisted as
    // edits or allowed to overwrite retained preferences.
    bool hiddenEdited = false;
    bool directLaunchEdited = false;
};

Q_DECLARE_METATYPE(NvApp)
