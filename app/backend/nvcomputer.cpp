#include "nvcomputer.h"
#include "nvapp.h"
#include "settings/compatfetcher.h"

#include <QUdpSocket>
#include <QHostInfo>
#include <QHash>
#include <QNetworkInterface>
#include <QNetworkProxy>
#include <QXmlStreamReader>

#include <chrono>
#include <exception>
#include <stdexcept>

#define SER_NAME "hostname"
#define SER_UUID "uuid"
#define SER_MAC "mac"
#define SER_LOCALADDR "localaddress"
#define SER_LOCALPORT "localport"
#define SER_REMOTEADDR "remoteaddress"
#define SER_REMOTEPORT "remoteport"
#define SER_MANUALADDR "manualaddress"
#define SER_MANUALPORT "manualport"
#define SER_IPV6ADDR "ipv6address"
#define SER_IPV6PORT "ipv6port"
#define SER_APPLIST "apps"
// Completeness travels with the saved app catalog. Older saved hosts lack this
// key and must restore conservatively as non-authoritative.
#define SER_APPLISTCOMPLETE "applistcomplete"
// Retained preferences live outside the app catalog so ambiguous or absent
// live rows cannot erase them. Releases predating this key ignore the array
// and can drop retained-only choices on their next host save; that rollback
// data-loss limitation is accepted because mirroring them into SER_APPLIST
// would reintroduce wrong-app identity matches.
#define SER_APPPREFS "appprefs"
#define SER_SRVCERT "srvcert"
#define SER_CUSTOMNAME "customname"
#define SER_NVIDIASOFTWARE "nvidiasw"

namespace {

bool appListRowLess(const NvApp& app1, const NvApp& app2)
{
    const QString name1 = app1.name.toLower();
    const QString name2 = app2.name.toLower();
    if (name1 != name2) {
        return name1 < name2;
    }
    if (app1.name != app2.name) {
        return app1.name < app2.name;
    }
    if (app1.id != app2.id) {
        return app1.id < app2.id;
    }
    if (app1.uuid != app2.uuid) {
        return app1.uuid < app2.uuid;
    }
    if (app1.hdrSupported != app2.hdrSupported) {
        return app1.hdrSupported < app2.hdrSupported;
    }
    if (app1.isAppCollectorGame != app2.isAppCollectorGame) {
        return app1.isAppCollectorGame < app2.isAppCollectorGame;
    }
    if (app1.hidden != app2.hidden) {
        return app1.hidden < app2.hidden;
    }
    return app1.directLaunch < app2.directLaunch;
}

// GameStream host catalog identity contract:
// - A unique non-empty UUID identifies an app when present.
// - When UUID is absent/ambiguous, the host numeric app ID is the identity
//   contract for retained preferences while that numeric ID stays present in
//   observed catalogs.
// - An observed absence from a complete catalog drops the numeric-ID binding
//   (id = 0) while preserving the retained choice, so a later successor
//   reusing the ID cannot inherit it. A retained preference with a known UUID
//   never keeps an unmatched numeric fallback (even when that UUID appears on
//   ambiguous duplicate rows); a later unique UUID match can still rebind the
//   choice. UUID-less preferences keep their numeric binding only while that
//   ID remains present in a complete catalog.
// - A catalog containing incomplete/dropped records is non-authoritative:
//   valid siblings are kept, but retained preferences are neither transferred
//   nor applied nor detached (by UUID or numeric ID) until a complete catalog
//   restores authoritative matching. This keeps a dropped record sharing a
//   UUID or numeric ID from handing its choice to a different app or losing a
//   binding that a later complete catalog will restore.
// - Known UUIDs are preserved when catalogs omit UUIDs, and numeric-ID
//   fallback is rejected when both sides carry different known UUIDs.
// - Unavoidable limit: after an observed absence from a complete catalog a
//   preference without a UUID cannot be identified again, and a host that
//   swaps apps on one numeric ID without an intervening absence or UUIDs
//   cannot be distinguished from a rename by numeric fallback.

bool isLiveSelectionUuidCompatible(const QVector<NvApp>& appList,
                                    const QHash<QString, int>& liveUuidCounts,
                                    const QHash<int, int>& liveIdCounts,
                                    int appId,
                                    const QString& appUuid)
{
    if (appUuid.isEmpty()) {
        return true;
    }
    if (liveIdCounts.value(appId) != 1) {
        return false;
    }
    for (const NvApp& app : appList) {
        if (app.id != appId) {
            continue;
        }
        if (app.uuid == appUuid) {
            return true;
        }
        // The live row may temporarily omit the selected UUID, but only if
        // that UUID no longer exists on another live row.
        return app.uuid.isEmpty() && liveUuidCounts.value(appUuid) == 0;
    }
    return false;
}

bool canPreserveSelectedUuid(const QVector<NvApp>& appList,
                             const QHash<QString, int>& liveUuidCounts,
                             const QHash<int, int>& liveIdCounts,
                             int appId,
                             const QString& appUuid)
{
    if (appUuid.isEmpty()) {
        return false;
    }
    if (liveUuidCounts.value(appUuid) == 1) {
        for (const NvApp& app : appList) {
            if (!app.uuid.isEmpty() && app.uuid == appUuid) {
                return app.id == appId;
            }
        }
        return false;
    }
    if (liveUuidCounts.value(appUuid) != 0) {
        // Duplicate UUIDs are ambiguous; numeric identity may still be used
        // only if the live row itself matches.
        return false;
    }
    return isLiveSelectionUuidCompatible(appList, liveUuidCounts, liveIdCounts,
                                         appId, appUuid);
}

void syncRetainedAppPreferences(QVector<NvApp>& retained, const QVector<NvApp>& apps, bool authoritative,
                                bool seedDirectLaunchUuid = true)
{
    if (!authoritative) {
        // A catalog with incomplete/dropped records cannot authoritatively
        // identify app rows even by UUID, so leave retained bindings untouched
        // until a complete catalog restores matching.
        return;
    }
    if (apps.isEmpty()) {
        return;
    }

    QHash<QString, int> appUuidCounts;
    QHash<QString, int> retainedUuidCounts;
    QHash<int, int> appIdCounts;
    QHash<int, int> retainedIdCounts;
    for (const NvApp& app : apps) {
        if (!app.uuid.isEmpty()) {
            appUuidCounts[app.uuid]++;
        }
        appIdCounts[app.id]++;
    }
    for (const NvApp& pref : retained) {
        if (!pref.uuid.isEmpty()) {
            retainedUuidCounts[pref.uuid]++;
        }
        retainedIdCounts[pref.id]++;
    }

    QVector<char> matchedApp(apps.size(), 0);
    QVector<char> matchedPref(retained.size(), 0);
    QVector<char> removePref(retained.size(), 0);

    auto applyAppToPref = [&](int appIndex, int prefIndex) {
        const NvApp& app = apps[appIndex];
        NvApp& pref = retained[prefIndex];
        const bool matchedKnownUuid = !pref.uuid.isEmpty() &&
                !app.uuid.isEmpty() && pref.uuid == app.uuid &&
                appUuidCounts.value(app.uuid) == 1;
        pref.id = app.id;
        if (!pref.directLaunchContinuityBroken &&
                pref.uuid.isEmpty() && !app.uuid.isEmpty() &&
                appUuidCounts.value(app.uuid) == 1) {
            pref.uuid = app.uuid;
        }
        if (matchedKnownUuid) {
            pref.directLaunchContinuityBroken = false;
        }
        // Only explicit user edits are authoritative. Catalog defaults and
        // values copied from retained preferences during an earlier refresh
        // must not overwrite a saved preference that couldn't be matched there.
        if (app.hiddenEdited) {
            pref.hidden = app.hidden;
        }
        if (app.directLaunchEdited) {
            pref.directLaunch = app.directLaunch;
        }
        matchedApp[appIndex] = 1;
        matchedPref[prefIndex] = 1;
        if (!pref.hidden && !pref.directLaunch) {
            removePref[prefIndex] = 1;
        }
    };

    for (int i = 0; i < apps.size(); i++) {
        const QString& uuid = apps[i].uuid;
        if (uuid.isEmpty() ||
                appUuidCounts.value(uuid) != 1 ||
                retainedUuidCounts.value(uuid) != 1) {
            continue;
        }
        for (int j = 0; j < retained.size(); j++) {
            if (!matchedPref[j] && retained[j].uuid == uuid) {
                applyAppToPref(i, j);
                break;
            }
        }
    }

    // UUID matches may have changed retained IDs; recompute before numeric fallback.
    retainedIdCounts.clear();
    for (const NvApp& pref : retained) {
        retainedIdCounts[pref.id]++;
    }

    for (int i = 0; i < apps.size(); i++) {
        if (matchedApp[i]) {
            continue;
        }
        const int id = apps[i].id;
        if (appIdCounts.value(id) != 1 || retainedIdCounts.value(id) != 1) {
            continue;
        }
        const QString& appUuid = apps[i].uuid;
        for (int j = 0; j < retained.size(); j++) {
            if (!matchedPref[j] && retained[j].id == id) {
                if (!appUuid.isEmpty() && !retained[j].uuid.isEmpty() && appUuid != retained[j].uuid) {
                    continue;
                }
                if (appUuid.isEmpty() && !retained[j].uuid.isEmpty() &&
                        appUuidCounts.value(retained[j].uuid) > 0) {
                    // The retained UUID still exists on another live row, so
                    // this UUID-less row cannot claim its numeric-ID fallback.
                    continue;
                }
                applyAppToPref(i, j);
                break;
            }
        }
    }

    for (int i = retained.size() - 1; i >= 0; i--) {
        if (removePref[i]) {
            retained.removeAt(i);
        }
    }

    // UUID matches may have changed IDs and removals may have dropped entries.
    retainedUuidCounts.clear();
    retainedIdCounts.clear();
    for (const NvApp& pref : retained) {
        if (!pref.uuid.isEmpty()) {
            retainedUuidCounts[pref.uuid]++;
        }
        retainedIdCounts[pref.id]++;
    }

    for (int i = 0; i < apps.size(); i++) {
        if (matchedApp[i]) {
            continue;
        }
        const NvApp& app = apps[i];
        if (!app.hiddenEdited && !app.directLaunchEdited) {
            continue;
        }
        if (!app.hidden && !app.directLaunch) {
            continue;
        }
        const bool uuidUnique = !app.uuid.isEmpty() && appUuidCounts.value(app.uuid) == 1;
        const bool idUnique = appIdCounts.value(app.id) == 1;
        if (!uuidUnique && !idUnique) {
            continue;
        }
        NvApp pref;
        pref.id = app.id;
        pref.hidden = app.hidden;
        pref.directLaunch = app.directLaunch;
        // Legacy Direct Launch flags may stem from old ID-collision rows.
        // Do not promote them into durable UUID bindings during migration.
        const bool seedUuid = uuidUnique &&
                (!pref.directLaunch || seedDirectLaunchUuid);
        pref.uuid = seedUuid ? app.uuid : QString();
        const bool uuidRestorable = !pref.uuid.isEmpty() &&
                retainedUuidCounts.value(pref.uuid) == 0;
        const bool idRestorable = idUnique &&
                retainedIdCounts.value(pref.id) == 0;
        if (!uuidRestorable && !idRestorable) {
            // Keep existing ambiguous preferences instead of recording a new
            // choice that applyRetainedAppPreferences() cannot restore.
            continue;
        }
        retained.append(pref);
        if (!pref.uuid.isEmpty()) {
            retainedUuidCounts[pref.uuid]++;
        }
        retainedIdCounts[pref.id]++;
    }
}

void applyRetainedAppPreferences(QVector<NvApp>& retained, QVector<NvApp>& apps, bool authoritative)
{
    if (!authoritative) {
        // A catalog with incomplete/dropped records is non-authoritative even
        // for UUID matches, so do not apply retained preferences or detach
        // bindings; a complete catalog will restore authoritative matching.
        // However, if a nonempty filtered refresh omits a previously observed
        // Direct Launch target, remember the continuity break so a later
        // numeric-ID reuse does not auto-launch a different app.
        if (!apps.isEmpty()) {
            for (NvApp& pref : retained) {
                if (!pref.directLaunch) {
                    continue;
                }
                int identityMatches = 0;
                for (const NvApp& app : apps) {
                    if (!pref.uuid.isEmpty()) {
                        if (!app.uuid.isEmpty() && app.uuid == pref.uuid) {
                            identityMatches++;
                        }
                    }
                    else if (pref.id != 0 && app.id == pref.id) {
                        identityMatches++;
                    }
                }
                if (identityMatches != 1) {
                    pref.directLaunchContinuityBroken = true;
                }
            }
        }
        return;
    }
    if (retained.isEmpty() || apps.isEmpty()) {
        return;
    }

    QHash<QString, int> retainedUuidCounts;
    QHash<QString, int> appUuidCounts;
    QHash<int, int> retainedIdCounts;
    QHash<int, int> appIdCounts;
    for (const NvApp& pref : retained) {
        if (!pref.uuid.isEmpty()) {
            retainedUuidCounts[pref.uuid]++;
        }
        retainedIdCounts[pref.id]++;
    }
    for (const NvApp& app : apps) {
        if (!app.uuid.isEmpty()) {
            appUuidCounts[app.uuid]++;
        }
        appIdCounts[app.id]++;
    }

    QVector<char> matchedPref(retained.size(), 0);
    QVector<char> matchedApp(apps.size(), 0);

    for (int i = 0; i < apps.size(); i++) {
        const QString& uuid = apps[i].uuid;
        if (uuid.isEmpty() ||
                appUuidCounts.value(uuid) != 1 ||
                retainedUuidCounts.value(uuid) != 1) {
            continue;
        }
        for (int j = 0; j < retained.size(); j++) {
            if (!matchedPref[j] && retained[j].uuid == uuid) {
                retained[j].id = apps[i].id;
                retained[j].directLaunchContinuityBroken = false;
                apps[i].hidden = retained[j].hidden;
                apps[i].directLaunch = retained[j].directLaunch;
                matchedPref[j] = 1;
                matchedApp[i] = 1;
                break;
            }
        }
    }

    // UUID matches may have changed retained IDs; recount before numeric fallback.
    retainedIdCounts.clear();
    for (const NvApp& pref : retained) {
        retainedIdCounts[pref.id]++;
    }

    for (int i = 0; i < apps.size(); i++) {
        if (matchedApp[i]) {
            continue;
        }
        const int id = apps[i].id;
        if (appIdCounts.value(id) != 1 || retainedIdCounts.value(id) != 1) {
            continue;
        }
        const QString& appUuid = apps[i].uuid;
        for (int j = 0; j < retained.size(); j++) {
            if (!matchedPref[j] && retained[j].id == id) {
                if (!appUuid.isEmpty() && !retained[j].uuid.isEmpty() && appUuid != retained[j].uuid) {
                    continue;
                }
                if (appUuid.isEmpty() && !retained[j].uuid.isEmpty() &&
                        appUuidCounts.value(retained[j].uuid) > 0) {
                    // The retained UUID still exists on another live row, so
                    // this UUID-less row cannot claim its numeric-ID fallback.
                    continue;
                }
                const bool stableUuidIdentity = !retained[j].uuid.isEmpty() &&
                        !appUuid.isEmpty() && retained[j].uuid == appUuid &&
                        appUuidCounts.value(appUuid) == 1;
                if (stableUuidIdentity) {
                    retained[j].directLaunchContinuityBroken = false;
                }
                apps[i].hidden = retained[j].hidden;
                apps[i].directLaunch = retained[j].directLaunch &&
                        (!retained[j].directLaunchContinuityBroken || stableUuidIdentity);
                matchedPref[j] = 1;
                matchedApp[i] = 1;
                break;
            }
        }
    }

    // A retained preference left unmatched by this complete non-empty
    // catalog must not keep a numeric-ID fallback that could bind a later
    // successor reusing that ID. A known-UUID preference always expires its
    // numeric fallback here, including when its UUID appears on ambiguous
    // duplicate rows or when the old ID is already gone; the preference
    // survives and can still rebind through a later unique UUID match.
    // UUID-less preferences keep the continuous-ID fallback until that ID is
    // observed absent from a complete catalog.
    for (int j = 0; j < retained.size(); j++) {
        if (matchedPref[j]) {
            continue;
        }
        const NvApp& pref = retained[j];
        if (!pref.uuid.isEmpty() || appIdCounts.value(pref.id) == 0) {
            retained[j].id = 0;
        }
        if (pref.directLaunch) {
            retained[j].directLaunchContinuityBroken = true;
        }
    }
}

struct ParsedServerInfo
{
    QString hostname;
    QString uniqueId;
    QString pairStatus;
};

ParsedServerInfo parseServerInfoDocument(const QString& serverInfo)
{
    QXmlStreamReader xmlReader(serverInfo);
    ParsedServerInfo parsed;
    bool hasRoot = false;
    bool seenHostname = false;
    bool seenUniqueId = false;
    bool seenPairStatus = false;
    bool seenState = false;
    bool seenCurrentGame = false;

    int depth = 0;
    int fieldDepth = -1;
    QString fieldName;
    QString fieldText;
    while (!xmlReader.atEnd()) {
        const auto token = xmlReader.readNext();
        if (token == QXmlStreamReader::StartElement) {
            if (fieldDepth >= 0) {
                qWarning() << "Unexpected nested markup in server info XML";
                throw std::runtime_error("Invalid server info XML");
            }
            ++depth;
            const auto name = xmlReader.name();
            if (depth == 1 && name == QString("root")) {
                if (hasRoot) {
                    qWarning() << "Duplicate root element in server info XML";
                    throw std::runtime_error("Invalid server info XML");
                }
                hasRoot = true;
            }
            else if (name == QString("hostname") ||
                     name == QString("uniqueid") ||
                     name == QString("PairStatus") ||
                     name == QString("state") ||
                     name == QString("currentgame")) {
                if (depth != 2) {
                    qWarning() << "Nested server info field in XML:" << name.toString();
                    throw std::runtime_error("Invalid server info XML");
                }
                const QString canonicalName = name.toString();
                if ((canonicalName == QString("hostname") && seenHostname) ||
                        (canonicalName == QString("uniqueid") && seenUniqueId) ||
                        (canonicalName == QString("PairStatus") && seenPairStatus) ||
                        (canonicalName == QString("state") && seenState) ||
                        (canonicalName == QString("currentgame") && seenCurrentGame)) {
                    qWarning() << "Duplicate server info field in XML:" << canonicalName;
                    throw std::runtime_error("Invalid server info XML");
                }
                if (canonicalName == QString("hostname")) {
                    seenHostname = true;
                }
                else if (canonicalName == QString("uniqueid")) {
                    seenUniqueId = true;
                }
                else if (canonicalName == QString("PairStatus")) {
                    seenPairStatus = true;
                }
                else if (canonicalName == QString("state")) {
                    seenState = true;
                }
                else {
                    seenCurrentGame = true;
                }
                fieldName = canonicalName;
                fieldText.clear();
                fieldDepth = depth;
            }
        }
        else if (token == QXmlStreamReader::EndElement) {
            if (fieldDepth == depth && !fieldName.isEmpty()) {
                const QString value = fieldText.trimmed();
                if (fieldName == QString("hostname")) {
                    parsed.hostname = value;
                }
                else if (fieldName == QString("uniqueid")) {
                    parsed.uniqueId = value;
                }
                else if (fieldName == QString("PairStatus")) {
                    parsed.pairStatus = value;
                }
                fieldName.clear();
                fieldText.clear();
                fieldDepth = -1;
            }
            --depth;
        }
        else if (xmlReader.isCharacters() && fieldDepth >= 0 && depth == fieldDepth) {
            fieldText += xmlReader.text();
        }
    }

    if (xmlReader.hasError() ||
            !hasRoot ||
            !seenHostname ||
            !seenUniqueId ||
            !seenPairStatus ||
            parsed.uniqueId.isEmpty() ||
            (parsed.pairStatus != QString("0") && parsed.pairStatus != QString("1"))) {
        qWarning() << "Invalid or incomplete server info XML";
        throw std::runtime_error("Invalid server info XML");
    }

    return parsed;
}

} // namespace

QString NvComputer::validateServerInfoDocument(const QString& serverInfo)
{
    return parseServerInfoDocument(serverInfo).uniqueId;
}

quint64 NvComputer::monotonicTimestamp()
{
    return static_cast<quint64>(std::chrono::duration_cast<std::chrono::nanoseconds>(
        std::chrono::steady_clock::now().time_since_epoch()).count());
}

NvComputer::NvComputer(QSettings& settings)
{
    this->name = settings.value(SER_NAME).toString();
    // Older settings files may carry surrounding whitespace from a legacy
    // import. Trim on load and serialize so matching against live server-info
    // UUIDs is consistent; unpadded values are unchanged.
    this->uuid = settings.value(SER_UUID).toString().trimmed();
    this->hasCustomName = settings.value(SER_CUSTOMNAME).toBool();
    this->macAddress = settings.value(SER_MAC).toByteArray();
    this->localAddress = NvAddress(settings.value(SER_LOCALADDR).toString(),
                                   settings.value(SER_LOCALPORT, QVariant(DEFAULT_HTTP_PORT)).toUInt());
    this->remoteAddress = NvAddress(settings.value(SER_REMOTEADDR).toString(),
                                    settings.value(SER_REMOTEPORT, QVariant(DEFAULT_HTTP_PORT)).toUInt());
    this->ipv6Address = NvAddress(settings.value(SER_IPV6ADDR).toString(),
                                  settings.value(SER_IPV6PORT, QVariant(DEFAULT_HTTP_PORT)).toUInt());
    this->manualAddress = NvAddress(settings.value(SER_MANUALADDR).toString(),
                                    settings.value(SER_MANUALPORT, QVariant(DEFAULT_HTTP_PORT)).toUInt());
    this->serverCert = QSslCertificate(settings.value(SER_SRVCERT).toByteArray());
    this->isNvidiaServerSoftware = settings.value(SER_NVIDIASOFTWARE).toBool();

    // Legacy settings wrote Hide/Direct Launch only on cached app rows and
    // carry neither retained-preference metadata nor catalog completeness.
    // New-format saves always set applistcomplete alongside a non-empty app
    // list (and serialize appprefs when preferences exist), so the absence of
    // both keys identifies legacy data.
    const bool hasLegacyAppSettings = !settings.contains(SER_APPLISTCOMPLETE) &&
            !settings.contains(SER_APPPREFS "/size");

    int appCount = settings.beginReadArray(SER_APPLIST);
    this->appList.reserve(appCount);
    for (int i = 0; i < appCount; i++) {
        settings.setArrayIndex(i);

        NvApp app(settings);
        // Persisted catalog rows may predate the separate preference store;
        // treat their saved non-default flags as explicit preferences.
        app.hiddenEdited = app.hidden;
        app.directLaunchEdited = app.directLaunch;
        this->appList.append(app);
    }
    settings.endArray();
    // Keep older catalogs non-authoritative until a complete live refresh.
    this->appListComplete = settings.value(SER_APPLISTCOMPLETE, false).toBool();

    int prefCount = settings.beginReadArray(SER_APPPREFS);
    this->retainedAppPreferences.reserve(prefCount);
    for (int i = 0; i < prefCount; i++) {
        settings.setArrayIndex(i);
        NvApp pref(settings);
        if (pref.hidden || pref.directLaunch) {
            this->retainedAppPreferences.append(pref);
        }
    }
    settings.endArray();

    if (hasLegacyAppSettings && this->retainedAppPreferences.isEmpty()) {
        // Seed retained preferences from legacy cached flags before the first
        // complete refresh replaces the cached catalog. Passing true runs only
        // the creation path against an initially empty retained store; the
        // cached catalog itself stays non-authoritative because appListComplete
        // remains false. Unique UUID / unambiguous numeric-ID rules prevent
        // guessing on duplicate or ambiguous legacy rows, legacy Direct Launch
        // flags do not seed durable UUID bindings, and existing appprefs
        // entries are never merged or overwritten here.
        syncRetainedAppPreferences(this->retainedAppPreferences, this->appList, true, false);
    }
    sortAppList();

    this->currentGameId = 0;
    this->quitVerificationInFlight = false;
    this->pairState = PS_UNKNOWN;
    this->state = CS_UNKNOWN;
    this->gfeVersion = nullptr;
    this->appVersion = nullptr;
    this->maxLumaPixelsHEVC = 0;
    this->serverCodecModeSupport = 0;
    this->pendingQuit = false;
    this->pendingQuitRequestId = 0;
    this->pendingQuitDispatchCommitted = false;
    this->activeQuitTasks = 0;
    this->activeCatalogFetches = 0;
    this->deleteRequested = false;
    this->deleteScheduled = false;
    this->gpuModel = nullptr;
    this->isSupportedServerVersion = true;
    this->externalPort = this->remoteAddress.port();
    this->activeHttpsPort = 0;
}

void NvComputer::setRemoteAddress(QHostAddress address)
{
    QWriteLocker lock(&this->lock);

    Q_ASSERT(this->externalPort != 0);

    this->remoteAddress = NvAddress(address, this->externalPort);
}

void NvComputer::serialize(QSettings& settings, bool serializeApps) const
{
    QReadLocker lock(&this->lock);

    settings.setValue(SER_NAME, name);
    settings.setValue(SER_CUSTOMNAME, hasCustomName);
    settings.setValue(SER_UUID, uuid.trimmed());
    settings.setValue(SER_MAC, macAddress);
    settings.setValue(SER_LOCALADDR, localAddress.address());
    settings.setValue(SER_LOCALPORT, localAddress.port());
    settings.setValue(SER_REMOTEADDR, remoteAddress.address());
    settings.setValue(SER_REMOTEPORT, remoteAddress.port());
    settings.setValue(SER_IPV6ADDR, ipv6Address.address());
    settings.setValue(SER_IPV6PORT, ipv6Address.port());
    settings.setValue(SER_MANUALADDR, manualAddress.address());
    settings.setValue(SER_MANUALPORT, manualAddress.port());
    settings.setValue(SER_SRVCERT, serverCert.toPem());
    settings.setValue(SER_NVIDIASOFTWARE, isNvidiaServerSoftware);

    // Avoid deleting an existing applist if we couldn't get one
    if (!appList.isEmpty() && serializeApps) {
        settings.remove(SER_APPLIST);
        settings.beginWriteArray(SER_APPLIST);
        for (int i = 0; i < appList.count(); i++) {
            settings.setArrayIndex(i);
            appList[i].serialize(settings);
        }
        settings.endArray();
        settings.setValue(SER_APPLISTCOMPLETE, appListComplete);
    }

    {
        // Older releases ignore SER_APPPREFS, so downgrading and saving this
        // host can lose retained-only preferences. There is no safe legacy
        // mirror because SER_APPLIST is the live catalog identity source.
        QVector<NvApp> persistedPreferences = retainedAppPreferences;
        syncRetainedAppPreferences(persistedPreferences, appList, appListComplete);
        settings.remove(SER_APPPREFS);
        if (!persistedPreferences.isEmpty()) {
            settings.beginWriteArray(SER_APPPREFS);
            for (int i = 0; i < persistedPreferences.count(); i++) {
                settings.setArrayIndex(i);
                persistedPreferences[i].serialize(settings);
            }
            settings.endArray();
        }
    }
}

bool NvComputer::isEqualSerialized(const NvComputer &that) const
{
    return this->name == that.name &&
           this->hasCustomName == that.hasCustomName &&
           this->uuid == that.uuid &&
           this->macAddress == that.macAddress &&
           this->localAddress == that.localAddress &&
           this->remoteAddress == that.remoteAddress &&
           this->ipv6Address == that.ipv6Address &&
           this->manualAddress == that.manualAddress &&
           this->serverCert == that.serverCert &&
           this->isNvidiaServerSoftware == that.isNvidiaServerSoftware &&
           this->apolloVersion == that.apolloVersion &&
           this->serverCommands == that.serverCommands &&
           this->serverPermissions == that.serverPermissions &&
           this->appList == that.appList &&
           this->appListComplete == that.appListComplete &&
           this->retainedAppPreferences == that.retainedAppPreferences;
}

bool NvComputer::isAppListComplete() const
{
    QReadLocker readLocker(&lock);
    return appListComplete;
}

bool NvComputer::isDeletePending() const
{
    QReadLocker readLocker(&lock);
    return deleteRequested || deleteScheduled;
}

bool NvComputer::markCatalogContinuityBroken()
{
    bool changed = false;
    for (NvApp& pref : retainedAppPreferences) {
        if (pref.directLaunch && !pref.directLaunchContinuityBroken) {
            pref.directLaunchContinuityBroken = true;
            changed = true;
        }
    }
    return changed;
}

QVector<NvApp> NvComputer::snapshotAppList(bool* complete) const
{
    QReadLocker readLocker(&lock);
    if (complete != nullptr) {
        *complete = appListComplete;
    }
    return appList;
}

QVector<NvApp> NvComputer::snapshotAppList(bool* complete, int* runningAppId,
                                         quint64* catalogGenerationOut) const
{
    QReadLocker readLocker(&lock);
    if (complete != nullptr) {
        *complete = appListComplete;
    }
    if (runningAppId != nullptr) {
        *runningAppId = currentGameId;
    }
    if (catalogGenerationOut != nullptr) {
        *catalogGenerationOut = catalogGeneration;
    }
    return appList;
}

void NvComputer::sortAppList()
{
    std::stable_sort(appList.begin(), appList.end(), appListRowLess);
}

NvComputer::NvComputer(NvHTTP& http, QString serverInfo)
{
    this->runningStateObservationTimestamp = NvComputer::monotonicTimestamp();
    const ParsedServerInfo parsedServerInfo = parseServerInfoDocument(serverInfo);

    this->serverCert = http.serverCert();

    this->hasCustomName = false;
    this->name = parsedServerInfo.hostname;
    if (this->name.isEmpty()) {
        this->name = "UNKNOWN";
    }

    this->uuid = parsedServerInfo.uniqueId;
    QString newMacString = NvHTTP::getXmlString(serverInfo, "mac");
    if (newMacString != "00:00:00:00:00:00") {
        QStringList macOctets = newMacString.split(':');
        for (const QString& macOctet : macOctets) {
            this->macAddress.append((char) macOctet.toInt(nullptr, 16));
        }
    }

    QString codecSupport = NvHTTP::getXmlString(serverInfo, "ServerCodecModeSupport");
    if (!codecSupport.isEmpty()) {
        this->serverCodecModeSupport = codecSupport.toInt();
    }
    else {
        // Assume H.264 is always supported
        this->serverCodecModeSupport = SCM_H264;
    }

    QString maxLumaPixelsHEVC = NvHTTP::getXmlString(serverInfo, "MaxLumaPixelsHEVC");
    if (!maxLumaPixelsHEVC.isEmpty()) {
        this->maxLumaPixelsHEVC = maxLumaPixelsHEVC.toInt();
    }
    else {
        this->maxLumaPixelsHEVC = 0;
    }

    try {
        this->displayModes = NvHTTP::getDisplayModeList(serverInfo);
        std::stable_sort(this->displayModes.begin(), this->displayModes.end(),
                         [](const NvDisplayMode& mode1, const NvDisplayMode& mode2) {
            return (uint64_t)mode1.width * mode1.height * mode1.refreshRate <
                    (uint64_t)mode2.width * mode2.height * mode2.refreshRate;
        });
    } catch (const std::runtime_error& e) {
        qWarning() << "Failed to parse display modes:" << e.what();
        this->displayModes.clear();
    }

    // We can get an IPv4 loopback address if we're using the GS IPv6 Forwarder
    this->localAddress = NvAddress(NvHTTP::getXmlString(serverInfo, "LocalIP"), http.httpPort());
    if (this->localAddress.address().startsWith("127.")) {
        this->localAddress = NvAddress();
    }

    QString httpsPort = NvHTTP::getXmlString(serverInfo, "HttpsPort");
    if (httpsPort.isEmpty() || (this->activeHttpsPort = httpsPort.toUShort()) == 0) {
        this->activeHttpsPort = DEFAULT_HTTPS_PORT;
    }

    // This is an extension which is not present in GFE. It is present for Sunshine to be able
    // to support dynamic HTTP WAN ports without requiring the user to manually enter the port.
    QString remotePortStr = NvHTTP::getXmlString(serverInfo, "ExternalPort");
    if (remotePortStr.isEmpty() || (this->externalPort = remotePortStr.toUShort()) == 0) {
        this->externalPort = http.httpPort();
    }

    QString remoteAddress = NvHTTP::getXmlString(serverInfo, "ExternalIP");
    if (!remoteAddress.isEmpty()) {
        this->remoteAddress = NvAddress(remoteAddress, this->externalPort);
    }
    else {
        this->remoteAddress = NvAddress();
    }

    // Real Nvidia host software (GeForce Experience and RTX Experience) both use the 'Mjolnir'
    // codename in the state field and no version of Sunshine does. We can use this to bypass
    // some assumptions about Nvidia hardware that don't apply to Sunshine hosts.
    this->isNvidiaServerSoftware = NvHTTP::getXmlString(serverInfo, "state").contains("MJOLNIR");

    this->pairState = parsedServerInfo.pairStatus == QString("1") ?
                PS_PAIRED : PS_NOT_PAIRED;

    // Check for Apollo server support
    this->apolloVersion = NvHTTP::getXmlString(serverInfo, "ApolloVersion");
    if (!this->apolloVersion.isEmpty()) {
        qDebug() << "Apollo server detected, version:" << this->apolloVersion;
    }
    this->currentGameId = NvHTTP::getCurrentGame(serverInfo);
    this->appVersion = NvHTTP::getXmlString(serverInfo, "appversion");
    this->gfeVersion = NvHTTP::getXmlString(serverInfo, "GfeVersion");
    this->gpuModel = NvHTTP::getXmlString(serverInfo, "gputype");
    this->activeAddress = http.address();
    this->state = NvComputer::CS_ONLINE;
    this->pendingQuit = false;
    this->pendingQuitRequestId = 0;
    this->pendingQuitDispatchCommitted = false;
    this->quitVerificationInFlight = false;
    this->activeQuitTasks = 0;
    this->activeCatalogFetches = 0;
    this->deleteRequested = false;
    this->deleteScheduled = false;
    this->isSupportedServerVersion = CompatFetcher::isGfeVersionSupported(this->gfeVersion);
    
    // Parse server commands (Apollo/Sunshine servers only)
    this->serverCommands = NvHTTP::getXmlArray(serverInfo, "ServerCommand");
    
    // Parse server permissions (Apollo servers only)
    QString permissionStr = NvHTTP::getXmlString(serverInfo, "Permission");
    if (!permissionStr.isEmpty()) {
        bool ok;
        this->serverPermissions = permissionStr.toUInt(&ok);
        if (ok) {
            qDebug() << "Apollo server permissions:" << QString("0x%1").arg(this->serverPermissions, 0, 16) << "(" << this->serverPermissions << ")";
        } else {
            qWarning() << "Failed to parse server permissions:" << permissionStr;
            this->serverPermissions = 0;
        }
    } else {
        this->serverPermissions = 0;
    }
}

bool NvComputer::wake() const
{
    QByteArray wolPayload;

    {
        QReadLocker readLocker(&lock);

        if (state == NvComputer::CS_ONLINE) {
            qWarning() << name << "is already online";
            return true;
        }

        if (macAddress.isEmpty()) {
            qWarning() << name << "has no MAC address stored";
            return false;
        }

        // Create the WoL payload
        wolPayload.append(QByteArray::fromHex("FFFFFFFFFFFF"));
        for (int i = 0; i < 16; i++) {
            wolPayload.append(macAddress);
        }
        Q_ASSERT(wolPayload.size() == 102);
    }

    // Ports used as-is
    const quint16 STATIC_WOL_PORTS[] = {
        9, // Standard WOL port (privileged port)
        47009, // Port opened by Moonlight Internet Hosting Tool for WoL (non-privileged port)
    };

    // Ports offset by the HTTP base port for hosts using alternate ports
    const quint16 DYNAMIC_WOL_PORTS[] = {
        47998, 47999, 48000, 48002, 48010, // Ports opened by GFE
    };

    // Add the addresses that we know this host to be
    // and broadcast addresses for this link just in
    // case the host has timed out in ARP entries.
    QMap<QString, quint16> addressMap;
    QSet<quint16> basePortSet;
    for (const NvAddress& addr : uniqueAddresses()) {
        addressMap.insert(addr.address(), addr.port());
        basePortSet.insert(addr.port());
    }
    addressMap.insert("255.255.255.255", 0);

    // Try to broadcast on all available NICs
    for (const QNetworkInterface& nic : QNetworkInterface::allInterfaces()) {
        // Ensure the interface is up and skip the loopback adapter
        if ((nic.flags() & QNetworkInterface::IsUp) == 0 ||
                (nic.flags() & QNetworkInterface::IsLoopBack) != 0) {
            continue;
        }

        QHostAddress allNodesMulticast("FF02::1");
        for (const QNetworkAddressEntry& addr : nic.addressEntries()) {
            // Store the scope ID for this NIC if IPv6 is enabled
            if (!addr.ip().scopeId().isEmpty()) {
                allNodesMulticast.setScopeId(addr.ip().scopeId());
            }

            // Skip IPv6 which doesn't support broadcast
            if (!addr.broadcast().isNull()) {
                addressMap.insert(addr.broadcast().toString(), 0);
            }
        }

        if (!allNodesMulticast.scopeId().isEmpty()) {
            addressMap.insert(allNodesMulticast.toString(), 0);
        }
    }

    // Try all unique address strings or host names
    bool success = false;
    for (auto i = addressMap.constBegin(); i != addressMap.constEnd(); i++) {
        QHostAddress literalAddress;
        QList<QHostAddress> addressList;

        // If this is an IPv4/IPv6 literal, don't use QHostInfo::fromName() because that will
        // try to perform a reverse DNS lookup that leads to delays sending WoL packets.
        if (literalAddress.setAddress(i.key())) {
            addressList.append(literalAddress);
        }
        else {
            QHostInfo hostInfo = QHostInfo::fromName(i.key());
            if (hostInfo.error() != QHostInfo::NoError) {
                qWarning() << "Error resolving" << i.key() << ":" << hostInfo.errorString();
                continue;
            }

            addressList.append(hostInfo.addresses());
        }

        // Try all IP addresses that this string resolves to
        for (QHostAddress& address : addressList) {
            QUdpSocket sock;

            // Send to all static ports
            for (quint16 port : STATIC_WOL_PORTS) {
                if (sock.writeDatagram(wolPayload, address, port)) {
                    qInfo().nospace().noquote() << "Sent WoL packet to " << name << " via " << address.toString() << ":" << port;
                    success = true;
                }
                else {
                    qWarning() << "Send failed:" << sock.error();
                }
            }

            QList<quint16> basePorts;
            if (i.value() != 0) {
                // If we have a known base port for this address, use only that port
                basePorts.append(i.value());
            }
            else {
                // If this is a broadcast address without a known HTTP port, try all of them
                basePorts.append(basePortSet.values());
            }

            // Send to all dynamic ports using the HTTP port offset(s) for this address
            for (quint16 basePort : basePorts) {
                for (quint16 port : DYNAMIC_WOL_PORTS) {
                    port = (port - 47989) + basePort;

                    if (sock.writeDatagram(wolPayload, address, port)) {
                        qInfo().nospace().noquote() << "Sent WoL packet to " << name << " via " << address.toString() << ":" << port;
                        success = true;
                    }
                    else {
                        qWarning() << "Send failed:" << sock.error();
                    }
                }
            }
        }
    }

    return success;
}

NvComputer::ReachabilityType NvComputer::getActiveAddressReachability() const
{
    NvAddress copyOfActiveAddress;

    {
        QReadLocker readLocker(&lock);

        if (activeAddress.isNull()) {
            return ReachabilityType::RI_UNKNOWN;
        }

        // Grab a copy of the active address to avoid having to hold
        // the computer lock while doing socket operations
        copyOfActiveAddress = activeAddress;
    }

    QTcpSocket s;
    s.setProxy(QNetworkProxy::NoProxy);
    s.connectToHost(copyOfActiveAddress.address(), copyOfActiveAddress.port());
    if (s.waitForConnected(3000)) {
        Q_ASSERT(!s.localAddress().isNull());
        Q_ASSERT(!s.peerAddress().isNull());

        for (const QNetworkInterface& nic : QNetworkInterface::allInterfaces()) {
            // Ensure the interface is up
            if ((nic.flags() & QNetworkInterface::IsUp) == 0) {
                continue;
            }

            for (const QNetworkAddressEntry& addr : nic.addressEntries()) {
                if (addr.ip() == s.localAddress()) {
                    qInfo() << "Found matching interface:" << nic.humanReadableName() << nic.hardwareAddress() << nic.flags();

#if QT_VERSION >= QT_VERSION_CHECK(5, 11, 0)
                    qInfo() << "Interface Type:" << nic.type();
                    qInfo() << "Interface MTU:" << nic.maximumTransmissionUnit();

                    if (nic.type() == QNetworkInterface::Virtual ||
                            nic.type() == QNetworkInterface::Ppp) {
                        // Treat PPP and virtual interfaces as likely VPNs
                        return ReachabilityType::RI_VPN;
                    }

                    if (nic.maximumTransmissionUnit() != 0 && nic.maximumTransmissionUnit() < 1500) {
                        // Treat MTUs under 1500 as likely VPNs
                        return ReachabilityType::RI_VPN;
                    }
#endif

                    if (nic.flags() & QNetworkInterface::IsPointToPoint) {
                        // Treat point-to-point links as likely VPNs.
                        // This check detects OpenVPN on Unix-like OSes.
                        return ReachabilityType::RI_VPN;
                    }

#ifdef Q_OS_WINDOWS
                    if (nic.name().startsWith("iftype53_") || nic.name().startsWith("iftype131_")) {
                        // Match by NDIS interface type. These values are Microsoft's recommended values for VPN connections:
                        // https://learn.microsoft.com/en-US/troubleshoot/windows-client/networking/windows-connection-manager-disconnects-wlan#more-information
                        //
                        // The following VPNs use IF_TYPE_PROP_VIRTUAL under Windows:
                        //  - WireguardNT VPNs
                        //  - All WinTun-based VPNs (such as Slack Nebula)
                        //  - OpenVPN with tap-windows6
                        return ReachabilityType::RI_VPN;
                    }
#endif

                    if (nic.hardwareAddress().startsWith("00:FF", Qt::CaseInsensitive)) {
                        // OpenVPN TAP interfaces have a MAC address starting with 00:FF on Windows
                        return ReachabilityType::RI_VPN;
                    }

                    if (nic.humanReadableName().startsWith("ZeroTier")) {
                        // ZeroTier interfaces always start with "ZeroTier"
                        return ReachabilityType::RI_VPN;
                    }

                    if (nic.humanReadableName().contains("VPN")) {
                        // This one is just a final VPN heuristic if all else fails
                        return ReachabilityType::RI_VPN;
                    }

                    // Didn't meet any of our VPN heuristics. Let's see if the peer address is on-link.
                    Q_ASSERT(addr.prefixLength() >= 0);
                    if (addr.prefixLength() >= 0 && s.localAddress().isInSubnet(s.peerAddress(), addr.prefixLength())) {
                        return ReachabilityType::RI_LAN;
                    }

                    // Default to unknown if nothing else matched
                    return ReachabilityType::RI_UNKNOWN;
                }
            }
        }

        qWarning() << "No match found for address:" << s.localAddress();
        return ReachabilityType::RI_UNKNOWN;
    }
    else {
        // If we fail to connect, just pretend that it's not a VPN
        qWarning() << "Unable to check for reachability within 3 seconds";
        return ReachabilityType::RI_UNKNOWN;
    }
}

bool NvComputer::setRetainedHiddenPreference(int appId,
                                                 const QString& appUuid,
                                                 bool hidden,
                                                 bool liveAppPresent)
{
    // Caller must hold this->lock. Update retained Hide/Unhide choices
    // directly so an accepted edit does not depend on a later catalog sync
    // append, and allow revoking a retained Hide choice even when the app is
    // absent from the live catalog.
    if (!appListComplete) {
        // A filtered catalog cannot identify retained preferences even by
        // UUID, so preserve existing bindings until a complete refresh rather
        // than accepting an edit that cannot be validated/restored safely.
        return false;
    }
    if (liveAppPresent) {
        syncRetainedAppPreferences(retainedAppPreferences, appList, appListComplete);
    }

    QHash<QString, int> retainedUuidCounts;
    QHash<int, int> retainedIdCounts;
    for (const NvApp& pref : retainedAppPreferences) {
        if (!pref.uuid.isEmpty()) {
            retainedUuidCounts[pref.uuid]++;
        }
        retainedIdCounts[pref.id]++;
    }
    QHash<QString, int> liveUuidCounts;
    QHash<int, int> liveIdCounts;
    for (const NvApp& app : appList) {
        if (!app.uuid.isEmpty()) {
            liveUuidCounts[app.uuid]++;
        }
        liveIdCounts[app.id]++;
    }

    // Match a unique non-empty UUID first, then, only for a complete catalog,
    // a unique numeric ID without conflicting known UUIDs, using the same
    // uniqueness rules as applyRetainedAppPreferences() so an accepted target
    // can be restored.
    auto resolveTargets = [&]() {
        auto singleTarget = [](int index) {
            QVector<int> result;
            result.append(index);
            return result;
        };

        if (!appUuid.isEmpty()) {
            const bool liveUuidUnique = !liveAppPresent || liveUuidCounts.value(appUuid) == 1;
            const bool liveUuidPreserved = liveAppPresent &&
                    canPreserveSelectedUuid(appList, liveUuidCounts, liveIdCounts,
                                            appId, appUuid);
            if ((liveUuidUnique || liveUuidPreserved) &&
                    retainedUuidCounts.value(appUuid) == 1) {
                for (int i = 0; i < retainedAppPreferences.size(); i++) {
                    const NvApp& pref = retainedAppPreferences[i];
                    if (!pref.uuid.isEmpty() && pref.uuid == appUuid) {
                        return singleTarget(i);
                    }
                }
            }
        }

        if (appId == 0 || !appListComplete) {
            // Numeric ID 0 is the detached-binding sentinel, and a filtered
            // catalog cannot authoritatively resolve numeric IDs because a
            // dropped record may share the ID with a valid sibling.
            return QVector<int>();
        }

        if (liveAppPresent &&
                !isLiveSelectionUuidCompatible(appList, liveUuidCounts, liveIdCounts,
                                               appId, appUuid)) {
            return QVector<int>();
        }
        const bool liveIdUnique = !liveAppPresent || liveIdCounts.value(appId) == 1;
        if (!liveIdUnique || retainedIdCounts.value(appId) != 1) {
            return QVector<int>();
        }
        for (int i = 0; i < retainedAppPreferences.size(); i++) {
            const NvApp& pref = retainedAppPreferences[i];
            if (pref.id != appId) {
                continue;
            }
            if (!appUuid.isEmpty() && !pref.uuid.isEmpty() && pref.uuid != appUuid) {
                continue;
            }
            if (appUuid.isEmpty() && !pref.uuid.isEmpty()) {
                // A retained entry with a known UUID that is still present on
                // a live app belongs to that app, not to an app without UUID
                // that happens to occupy the same numeric ID.
                if (liveUuidCounts.value(pref.uuid) > 0) {
                    continue;
                }
            }
            return singleTarget(i);
        }
        return QVector<int>();
    };

    const QVector<int> targets = resolveTargets();

    QVector<NvApp> updatedPreferences = retainedAppPreferences;
    int targetIndex = targets.size() == 1 ? targets.first() : -1;

    auto bindTargetIdentity = [&](NvApp& pref) {
        if (!liveAppPresent) {
            return;
        }
        pref.id = appId;
        if (!pref.directLaunchContinuityBroken && pref.uuid.isEmpty() &&
                canPreserveSelectedUuid(appList, liveUuidCounts, liveIdCounts,
                                        appId, appUuid)) {
            pref.uuid = appUuid;
        }
    };

    if (!hidden) {
        if (targetIndex >= 0) {
            NvApp& pref = updatedPreferences[targetIndex];
            bindTargetIdentity(pref);
            pref.hidden = false;
            if (!pref.hidden && !pref.directLaunch) {
                updatedPreferences.removeAt(targetIndex);
            }
        }
        else {
            // The matching retained target could not be identified uniquely.
            // Refuse to claim the hide was cleared while a retained entry
            // still carries the flag, or an app returning with a UUID would
            // re-arm the stale preference with no rejection shown. If no
            // retained hide remains, the disable is a confirmed no-op.
            for (const NvApp& pref : updatedPreferences) {
                if (pref.hidden) {
                    return false;
                }
            }
        }
    }
    else {
        if (!liveAppPresent && targetIndex < 0) {
            // A stale UI row cannot create a new retained Hide choice without
            // a verified live row or an unambiguous retained entry.
            return false;
        }
        if (targetIndex < 0 && liveAppPresent) {
            // No retained entry exists yet for the newly hidden live app.
            const bool uuidUnique = !appUuid.isEmpty() && liveUuidCounts.value(appUuid) == 1;
            const bool preserveUuid = canPreserveSelectedUuid(
                    appList, liveUuidCounts, liveIdCounts, appId, appUuid);
            const bool idUnique = appListComplete && liveIdCounts.value(appId) == 1 &&
                    isLiveSelectionUuidCompatible(appList, liveUuidCounts, liveIdCounts,
                                                  appId, appUuid);
            if (preserveUuid || idUnique) {
                NvApp pref;
                pref.id = appId;
                pref.uuid = preserveUuid ? appUuid : QString();
                for (const NvApp& app : appList) {
                    if (preserveUuid
                            ? (uuidUnique ? (!app.uuid.isEmpty() && app.uuid == appUuid)
                                          : (app.id == appId))
                            : (app.id == appId)) {
                        pref.directLaunch = app.directLaunch;
                        break;
                    }
                }
                pref.hidden = true;
                targetIndex = updatedPreferences.size();
                updatedPreferences.append(pref);
            }
        }
        if (targetIndex < 0) {
            return false;
        }
        bindTargetIdentity(updatedPreferences[targetIndex]);
        NvApp& hiddenPref = updatedPreferences[targetIndex];
        if (!appUuid.isEmpty() && hiddenPref.directLaunchContinuityBroken &&
                hiddenPref.uuid != appUuid) {
            // Do not create an ID-only Hidden binding when broken Direct
            // Launch continuity prevented retaining the live UUID.
            return false;
        }
        hiddenPref.hidden = true;
    }

    if (liveAppPresent) {
        // Prefer the unique UUID row so a live app sharing its numeric ID
        // with another row (for example an entry with no UUID) is still
        // identified. Fall back to a unique numeric ID without a conflicting
        // known UUID only when the catalog is complete and the UUID cannot
        // identify the row.
        int liveIndex = -1;
        if (!appUuid.isEmpty() && liveUuidCounts.value(appUuid) == 1) {
            for (int i = 0; i < appList.size(); i++) {
                const NvApp& app = appList[i];
                if (!app.uuid.isEmpty() && app.uuid == appUuid) {
                    liveIndex = i;
                    break;
                }
            }
        }
        else if (appListComplete && liveIdCounts.value(appId) == 1) {
            for (int i = 0; i < appList.size(); i++) {
                const NvApp& app = appList[i];
                if (app.id != appId) {
                    continue;
                }
                if (!appUuid.isEmpty() && !app.uuid.isEmpty() && app.uuid != appUuid) {
                    continue;
                }
                liveIndex = i;
                break;
            }
        }

        QVector<NvApp> validationPreferences = updatedPreferences;
        QVector<NvApp> validationApps = appList;
        for (NvApp& app : validationApps) {
            app.hidden = false;
            app.directLaunch = false;
            app.hiddenEdited = false;
            app.directLaunchEdited = false;
        }
        applyRetainedAppPreferences(validationPreferences, validationApps, appListComplete);
        if (liveIndex < 0 || appList.at(liveIndex).id != appId ||
                validationApps[liveIndex].hidden != hidden) {
            // Reject before mutating state if the accepted choice cannot be
            // restored on the next unchanged refresh, so ambiguous retained
            // preferences are preserved and the live row stays unchanged.
            return false;
        }
    }

    retainedAppPreferences = updatedPreferences;
    return true;
}

bool NvComputer::setRetainedDirectLaunchPreference(int appId,
                                                     const QString& appUuid,
                                                     bool directLaunch,
                                                     bool liveAppPresent)
{
    // Caller must hold this->lock. Bring stale retained numeric IDs in line
    // with the current live catalog before binding the selection, so a
    // retained preference for an app that moved to a new ID cannot be matched
    // to the app that now occupies the old ID.
    if (!appListComplete) {
        // A filtered catalog cannot identify retained preferences even by
        // UUID, so preserve existing bindings until a complete refresh rather
        // than accepting an edit that cannot be validated/restored safely.
        return false;
    }
    if (liveAppPresent) {
        syncRetainedAppPreferences(retainedAppPreferences, appList, appListComplete);
    }

    QHash<QString, int> retainedUuidCounts;
    QHash<int, int> retainedIdCounts;
    for (const NvApp& pref : retainedAppPreferences) {
        if (!pref.uuid.isEmpty()) {
            retainedUuidCounts[pref.uuid]++;
        }
        retainedIdCounts[pref.id]++;
    }
    QHash<QString, int> liveUuidCounts;
    QHash<int, int> liveIdCounts;
    for (const NvApp& app : appList) {
        if (!app.uuid.isEmpty()) {
            liveUuidCounts[app.uuid]++;
        }
        liveIdCounts[app.id]++;
    }

    // Prefer a unique non-empty UUID match; otherwise, only for a complete
    // catalog, fall back to a unique numeric ID match without conflicting
    // known UUIDs. Uniqueness is checked against both sides like
    // applyRetainedAppPreferences() so an accepted target can actually be
    // restored on the next refresh.
    auto resolveTargets = [&]() {
        auto singleTarget = [](int index) {
            QVector<int> result;
            result.append(index);
            return result;
        };

        if (!appUuid.isEmpty()) {
            const bool liveUuidUnique = !liveAppPresent || liveUuidCounts.value(appUuid) == 1;
            const bool liveUuidPreserved = liveAppPresent &&
                    canPreserveSelectedUuid(appList, liveUuidCounts, liveIdCounts,
                                            appId, appUuid);
            if ((liveUuidUnique || liveUuidPreserved) &&
                    retainedUuidCounts.value(appUuid) == 1) {
                for (int i = 0; i < retainedAppPreferences.size(); i++) {
                    const NvApp& pref = retainedAppPreferences[i];
                    if (!pref.uuid.isEmpty() && pref.uuid == appUuid) {
                        return singleTarget(i);
                    }
                }
            }
        }

        if (appId == 0 || !appListComplete) {
            // Numeric ID 0 is the detached-binding sentinel, and a filtered
            // catalog cannot authoritatively resolve numeric IDs because a
            // dropped record may share the ID with a valid sibling.
            return QVector<int>();
        }

        if (liveAppPresent &&
                !isLiveSelectionUuidCompatible(appList, liveUuidCounts, liveIdCounts,
                                               appId, appUuid)) {
            return QVector<int>();
        }
        const bool liveIdUnique = !liveAppPresent || liveIdCounts.value(appId) == 1;
        if (!liveIdUnique || retainedIdCounts.value(appId) != 1) {
            return QVector<int>();
        }
        for (int i = 0; i < retainedAppPreferences.size(); i++) {
            const NvApp& pref = retainedAppPreferences[i];
            if (pref.id != appId) {
                continue;
            }
            if (!appUuid.isEmpty() && !pref.uuid.isEmpty() && pref.uuid != appUuid) {
                continue;
            }
            if (appUuid.isEmpty() && !pref.uuid.isEmpty()) {
                // A retained entry with a known UUID that is still present on
                // a live app belongs to that app, not to an app without UUID
                // that happens to occupy the same numeric ID.
                if (liveUuidCounts.value(pref.uuid) > 0) {
                    continue;
                }
            }
            return singleTarget(i);
        }
        return QVector<int>();
    };

    const QVector<int> targets = resolveTargets();

    auto bindTargetIdentity = [&](NvApp& pref) {
        if (!liveAppPresent) {
            return;
        }
        pref.id = appId;
        if (!pref.directLaunchContinuityBroken && pref.uuid.isEmpty() &&
                canPreserveSelectedUuid(appList, liveUuidCounts, liveIdCounts,
                                        appId, appUuid)) {
            pref.uuid = appUuid;
        }
    };

    if (!directLaunch) {
        if (targets.size() != 1) {
            // The matching retained target could not be identified uniquely.
            // Refuse to claim Direct Launch was cleared while a retained entry
            // still arms it, or an app returning with a UUID would re-arm the
            // stale preference with no rejection shown. If none remain armed,
            // the disable is a confirmed no-op.
            for (const NvApp& pref : retainedAppPreferences) {
                if (pref.directLaunch) {
                    return false;
                }
            }
            return true;
        }
        NvApp& pref = retainedAppPreferences[targets.first()];
        bindTargetIdentity(pref);
        pref.directLaunch = false;
        if (!pref.hidden && !pref.directLaunch) {
            retainedAppPreferences.removeAt(targets.first());
        }
        return true;
    }

    if (!liveAppPresent && targets.size() != 1) {
        // A stale UI row cannot replace the retained selection unless its
        // selected identity maps unambiguously to a retained entry.
        return false;
    }

    QVector<NvApp> updatedPreferences = retainedAppPreferences;
    int targetIndex = targets.size() == 1 ? targets.first() : -1;
    if (targetIndex < 0 && liveAppPresent) {
        // No retained entry exists yet for the newly selected live app.
        // Record it using a binding that applyRetainedAppPreferences() can
        // actually restore on the next catalog refresh.
        const bool uuidUnique = !appUuid.isEmpty() && liveUuidCounts.value(appUuid) == 1;
        const bool preserveUuid = canPreserveSelectedUuid(
                appList, liveUuidCounts, liveIdCounts, appId, appUuid);
        const bool idUnique = appListComplete && liveIdCounts.value(appId) == 1 &&
                isLiveSelectionUuidCompatible(appList, liveUuidCounts, liveIdCounts,
                                              appId, appUuid);
        if (preserveUuid || idUnique) {
            NvApp pref;
            pref.id = appId;
            pref.uuid = preserveUuid ? appUuid : QString();
            for (const NvApp& app : appList) {
                if (preserveUuid
                        ? (uuidUnique ? (!app.uuid.isEmpty() && app.uuid == appUuid)
                                      : (app.id == appId))
                        : (app.id == appId)) {
                    pref.hidden = app.hidden;
                    break;
                }
            }
            pref.directLaunch = true;
            targetIndex = updatedPreferences.size();
            updatedPreferences.append(pref);
        }
    }

    if (targetIndex < 0) {
        return false;
    }

    updatedPreferences[targetIndex].directLaunchContinuityBroken = false;
    bindTargetIdentity(updatedPreferences[targetIndex]);
    for (int i = updatedPreferences.size() - 1; i >= 0; i--) {
        NvApp& pref = updatedPreferences[i];
        pref.directLaunch = i == targetIndex;
        if (!pref.hidden && !pref.directLaunch) {
            updatedPreferences.removeAt(i);
        }
    }

    if (liveAppPresent) {
        QVector<NvApp> validationPreferences = updatedPreferences;
        QVector<NvApp> validationApps = appList;
        for (NvApp& app : validationApps) {
            app.hidden = false;
            app.directLaunch = false;
            app.hiddenEdited = false;
            app.directLaunchEdited = false;
        }
        applyRetainedAppPreferences(validationPreferences, validationApps, appListComplete);
        int appliedCount = 0;
        int appliedId = 0;
        for (const NvApp& app : validationApps) {
            if (app.directLaunch) {
                appliedCount++;
                appliedId = app.id;
            }
        }
        if (appliedCount != 1 || appliedId != appId) {
            // The selected binding cannot be restored from the retained
            // store. Reject before mutating state so ambiguous hidden
            // preferences are preserved and the live row is not enabled.
            return false;
        }
    }

    retainedAppPreferences = updatedPreferences;
    return true;
}

bool NvComputer::updateAppList(QVector<NvApp> newAppList, bool catalogComplete) {
    // Preserve client-owned attributes separately from the catalog so that
    // ambiguous duplicate-ID refreshes cannot erase them. Capture current
    // appList changes first, then apply retained preferences where the target
    // is uniquely identifiable (unique UUID first, then unique numeric ID when
    // the catalog is complete). A filtered catalog keeps its valid siblings
    // but is non-authoritative for preference transfer, application, and
    // absence detachment until a complete refresh restores matching.
    const QVector<NvApp> oldRetainedAppPreferences = retainedAppPreferences;
    const bool oldAppListComplete = appListComplete;

    // Normalize incoming rows to the same deterministic order as the stored
    // catalog so server-order-only changes (including same-name rows) do not
    // advance catalogGeneration.
    std::stable_sort(newAppList.begin(), newAppList.end(), appListRowLess);

    syncRetainedAppPreferences(retainedAppPreferences, appList, appListComplete);
    applyRetainedAppPreferences(retainedAppPreferences, newAppList, catalogComplete);

    const bool appListChanged = appList != newAppList;
    const bool changed = appListChanged ||
            oldRetainedAppPreferences != retainedAppPreferences ||
            oldAppListComplete != catalogComplete;

    if (appListChanged || oldAppListComplete != catalogComplete) {
        ++catalogGeneration;
    }
    if (appListChanged) {
        appList = newAppList;
        sortAppList();
    }
    appListComplete = catalogComplete;
    return changed;
}

QVector<NvAddress> NvComputer::uniqueAddresses() const
{
    QReadLocker readLocker(&lock);
    QVector<NvAddress> uniqueAddressList;

    // Start with addresses correctly ordered to prioritize local connections
    uniqueAddressList.append(localAddress);
    uniqueAddressList.append(remoteAddress);
    uniqueAddressList.append(manualAddress);
    uniqueAddressList.append(ipv6Address);
    uniqueAddressList.append(activeAddress);

    // Prune duplicates (always giving precedence to the first)
    for (int i = 0; i < uniqueAddressList.count(); i++) {
        if (uniqueAddressList[i].isNull()) {
            uniqueAddressList.remove(i);
            i--;
            continue;
        }
        for (int j = i + 1; j < uniqueAddressList.count(); j++) {
            if (uniqueAddressList[i] == uniqueAddressList[j]) {
                // Always remove the later occurrence
                uniqueAddressList.remove(j);
                j--;
            }
        }
    }

    // We must have at least 1 address
    Q_ASSERT(!uniqueAddressList.isEmpty());

    return uniqueAddressList;
}

bool NvComputer::update(const NvComputer& that)
{
    bool changed = false;

    // Lock us for write and them for read
    QWriteLocker thisLock(&this->lock);
    QReadLocker thatLock(&that.lock);

    // Every successful poll observation gets a new generation so a pending
    // quit cannot clear a same-ID successor observed after its check.
    ++this->runningStateGeneration;

    // Reject running-state changes from observations that predate the most
    // recent verified-idle boundary (late poll replies for the old app).
    const bool staleRunningObservation =
            this->verifiedIdleTimestamp != 0 &&
            that.runningStateObservationTimestamp != 0 &&
            that.runningStateObservationTimestamp <= this->verifiedIdleTimestamp;
    if (!staleRunningObservation) {
        this->runningStateObservationTimestamp = that.runningStateObservationTimestamp;
        if (this->currentGameId != that.currentGameId) {
            this->currentGameId = that.currentGameId;
            changed = true;
        }
    }

    // UUID may not change or we're talking to a new PC
    Q_ASSERT(this->uuid == that.uuid);

#define ASSIGN_IF_CHANGED(field)       \
    if (this->field != that.field) {   \
        this->field = that.field;      \
        changed = true;                \
    }

#define ASSIGN_IF_CHANGED_AND_NONEMPTY(field) \
    if (!that.field.isEmpty() &&              \
        this->field != that.field) {          \
        this->field = that.field;             \
        changed = true;                       \
    }

#define ASSIGN_IF_CHANGED_AND_NONNULL(field)  \
    if (!that.field.isNull() &&               \
        this->field != that.field) {          \
        this->field = that.field;             \
        changed = true;                       \
    }

    if (!hasCustomName) {
        // Only overwrite the name if it's not custom
        ASSIGN_IF_CHANGED(name);
    }
    ASSIGN_IF_CHANGED_AND_NONEMPTY(macAddress);
    ASSIGN_IF_CHANGED_AND_NONNULL(localAddress);
    ASSIGN_IF_CHANGED_AND_NONNULL(remoteAddress);
    ASSIGN_IF_CHANGED_AND_NONNULL(ipv6Address);
    ASSIGN_IF_CHANGED_AND_NONNULL(manualAddress);
    ASSIGN_IF_CHANGED(activeHttpsPort);
    ASSIGN_IF_CHANGED(externalPort);
    ASSIGN_IF_CHANGED(pairState);
    ASSIGN_IF_CHANGED(serverCodecModeSupport);
    ASSIGN_IF_CHANGED(activeAddress);
    ASSIGN_IF_CHANGED(state);
    ASSIGN_IF_CHANGED(gfeVersion);
    ASSIGN_IF_CHANGED(appVersion);
    ASSIGN_IF_CHANGED(isSupportedServerVersion);
    ASSIGN_IF_CHANGED(isNvidiaServerSoftware);
    ASSIGN_IF_CHANGED(maxLumaPixelsHEVC);
    ASSIGN_IF_CHANGED(gpuModel);
    ASSIGN_IF_CHANGED(apolloVersion);
    ASSIGN_IF_CHANGED_AND_NONNULL(serverCert);
    ASSIGN_IF_CHANGED_AND_NONEMPTY(displayModes);
    ASSIGN_IF_CHANGED(serverCommands);
    ASSIGN_IF_CHANGED(serverPermissions);

    if (!that.appList.isEmpty()) {
        // updateAppList() handles merging client-side attributes
        if (updateAppList(that.appList, that.appListComplete)) {
            changed = true;
        }
    }

    return changed;
}
