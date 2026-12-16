#include "clipboardmanager.h"
#include "nvcomputer.h"
#include "nvhttp.h"
#include "settings/artemissettings.h"
#include <QGuiApplication>
#include <QMimeData>
#include <QDebug>
#include <QNetworkReply>
#include <QNetworkRequest>
#include <QHttpMultiPart>
#include <QCryptographicHash>
#include <QThread>

// Matches Android CLIPBOARD_IDENTIFIER constant
const QString ClipboardManager::CLIPBOARD_IDENTIFIER = "artemis_qt_clipboard_sync";

namespace {
// The polling thread updates these fields under NvComputer::lock; snapshot them
// together so a transfer never mixes a new address with an old port.
struct Endpoint {
    NvAddress address;
    uint16_t httpsPort;
    QSslCertificate serverCert;
};

Endpoint endpointOf(NvComputer *computer)
{
    QReadLocker locker {&computer->lock};
    return {computer->activeAddress, computer->activeHttpsPort, computer->serverCert};
}
}  // namespace

// Static instance for singleton pattern
ClipboardManager* ClipboardManager::s_instance = nullptr;

ClipboardManager::ClipboardManager(QObject *parent)
    : QObject(parent)
    , m_clipboard(QGuiApplication::clipboard())
    , m_computer(nullptr)
    , m_http(nullptr)
    , m_smartSyncEnabled(false)
    , m_bidirectionalSync(true)
    , m_showToast(true)
    , m_hideContent(false)
    , m_maxClipboardSize(DEFAULT_MAX_SIZE)
    , m_enabled(false)
    , m_connected(false)
    , m_textOnlyMode(true)
    , m_maxContentSizeMB(1)
    , m_showNotifications(true)
    , m_syncInProgress(false)
{
    // Connect to clipboard changes (matches Android behavior)
    connect(m_clipboard, &QClipboard::dataChanged, this, &ClipboardManager::onClipboardChanged);
    
    // Load settings from persistent storage
    loadSettings();
}

void ClipboardManager::loadSettings()
{
    auto settings = ArtemisSettings::instance();
    
    // Load clipboard sync settings
    m_enabled = settings->clipboardSyncEnabled();
    m_smartSyncEnabled = m_enabled; // Smart sync follows enabled state
    m_bidirectionalSync = settings->clipboardSyncBidirectional();
    m_maxClipboardSize = settings->clipboardSyncMaxSize();
    m_maxContentSizeMB = m_maxClipboardSize / (1024 * 1024); // Convert bytes to MB
    
    qDebug() << "ClipboardManager: Loaded settings - enabled:" << m_enabled 
             << "bidirectional:" << m_bidirectionalSync 
             << "maxSize:" << m_maxClipboardSize << "bytes";
}

ClipboardManager::~ClipboardManager()
{
    disconnect();
    if (s_instance == this) {
        s_instance = nullptr;
    }
}

ClipboardManager* ClipboardManager::instance()
{
    if (!s_instance) {
        s_instance = new ClipboardManager();
    }
    return s_instance;
}

ClipboardManager* ClipboardManager::create(QQmlEngine *qmlEngine, QJSEngine *jsEngine)
{
    Q_UNUSED(qmlEngine)
    Q_UNUSED(jsEngine)

    ClipboardManager* inst = instance();
    // Explicitly tell the QML engine that C++ retains ownership.
    // This prevents QML from deleting the singleton instance when the engine shuts down
    // or if a QML component tries to take ownership, avoiding double-free crashes.
    QQmlEngine::setObjectOwnership(inst, QQmlEngine::CppOwnership);

    return inst;
}

bool ClipboardManager::isConnected() const
{
    QMutexLocker locker(&m_stateMutex);
    return m_connected;
}

void ClipboardManager::setConnection(NvComputer *computer, NvHTTP *http)
{
    setSessionConnection(computer, http);
}

quint64 ClipboardManager::setSessionConnection(NvComputer *computer, NvHTTP *http)
{
    QMutexLocker writeLocker(&m_clipboardWriteMutex);
    bool wasConnected;
    bool connected;
    quint64 generation;
    {
        QMutexLocker locker(&m_stateMutex);
        wasConnected = m_connected;
        // A live rebind keeps recent local-upload hashes so clipboard history
        // restored after an intervening change is not auto-uploaded to the new
        // host; ordinary teardown clears them in disconnect().
        resetSyncStateLocked(false);
        m_syncInProgress = false;
        m_computer = computer;
        m_http = http;
        connected = (computer != nullptr && http != nullptr);
        m_connected = connected;
        generation = ++m_connectionGeneration;
    }

    if (wasConnected != connected) {
        emit connectionChanged();
    }

    qDebug() << "ClipboardManager: Connected to" << (computer ? computer->name : "null");

    // Based on Artemis Android implementation, we don't need complex Apollo detection.
    // Clipboard sync endpoints work with any server that supports them.
    emit apolloSupportChanged(connected);

    if (connected) {
        qDebug() << "ClipboardManager: Apollo server detected - clipboard sync available";
    } else {
        qDebug() << "ClipboardManager: Non-Apollo server - clipboard sync not available";
    }

    return generation;
}

void ClipboardManager::resetSyncStateLocked(bool clear_local_history)
{
    // Keep remote provenance and the last host-sourced/uploaded text: while
    // that text is still on the device clipboard (or restored from clipboard
    // history after a live rebind), the new session must not upload it again.
    if (clear_local_history) {
        m_ownContentHashes.clear();
        ++m_historyClearGeneration;
    }
}

void ClipboardManager::refreshClipboardProvenance()
{
    const QMimeData *mimeData = m_clipboard->mimeData();
    const QString rawText = (mimeData && mimeData->hasText()) ? mimeData->text() : QString();
    const bool hasText = mimeData && mimeData->hasText();
    QMutexLocker locker(&m_stateMutex);
    if (!m_lastReceivedContent.isEmpty() && (!hasText || rawText != m_lastReceivedContent)) {
        m_lastReceivedContent.clear();
    }
    if (!m_lastSentContent.isEmpty() && (!hasText || rawText != m_lastSentContent)) {
        m_lastSentContent.clear();
    }
}

void ClipboardManager::disconnect()
{
    QMutexLocker writeLocker(&m_clipboardWriteMutex);
    bool wasConnected;
    {
        QMutexLocker locker(&m_stateMutex);
        m_computer = nullptr;
        m_http = nullptr;
        m_syncInProgress = false;
        resetSyncStateLocked(true);
        wasConnected = m_connected;
        m_connected = false;
        ++m_connectionGeneration;
    }

    if (wasConnected) {
        emit connectionChanged();
    }

    emit apolloSupportChanged(false);

    qDebug() << "ClipboardManager: Disconnected";
}

void ClipboardManager::disconnectIfOwned(quint64 generation)
{
    QMutexLocker writeLocker(&m_clipboardWriteMutex);
    bool wasConnected;
    {
        QMutexLocker locker(&m_stateMutex);
        if (generation == 0 || generation != m_connectionGeneration) {
            return;
        }
        m_computer = nullptr;
        m_http = nullptr;
        m_syncInProgress = false;
        resetSyncStateLocked(true);
        wasConnected = m_connected;
        m_connected = false;
        ++m_connectionGeneration;
    }

    if (wasConnected) {
        emit connectionChanged();
    }

    emit apolloSupportChanged(false);

    qDebug() << "ClipboardManager: Disconnected";
}

bool ClipboardManager::sendClipboard(bool force)
{
    quint64 generation;
    {
        QMutexLocker locker(&m_stateMutex);
        if (!m_http || !m_computer) {
            qWarning() << "ClipboardManager: No connection available for clipboard sync";
            return false;
        }
        if (m_syncInProgress) {
            qDebug() << "ClipboardManager: Sync already in progress, skipping";
            return false;
        }
        generation = m_connectionGeneration;
    }

    if (!isClipboardSyncSupported()) {
        qWarning() << "ClipboardManager: Clipboard sync not supported (not an Apollo server)";
        emit clipboardSyncFailed("Clipboard sync only works with Apollo/Sunshine servers");
        return false;
    }

    QString clipboardText = getClipboardContent(force);
    if (clipboardText.isNull()) {
        qDebug() << "ClipboardManager: No clipboard content to send";
        return false;
    }

    return sendClipboardToServer(clipboardText, generation);
}

bool ClipboardManager::getClipboard()
{
    quint64 generation;
    {
        QMutexLocker locker(&m_stateMutex);
        if (!m_http || !m_computer) {
            qWarning() << "ClipboardManager: No connection available for clipboard sync";
            return false;
        }
        if (m_syncInProgress) {
            qDebug() << "ClipboardManager: Sync already in progress, skipping";
            return false;
        }
        generation = m_connectionGeneration;
    }

    if (!isClipboardSyncSupported()) {
        qWarning() << "ClipboardManager: Clipboard sync not supported (not an Apollo server)";
        emit clipboardSyncFailed("Clipboard sync only works with Apollo/Sunshine servers");
        return false;
    }

    QString clipboardContent = getClipboardFromServer(generation);
    if (!clipboardContent.isNull()) {
        if (!setClipboardContent(clipboardContent, generation)) {
            return false;
        }
        emit clipboardSyncCompleted();

        if (m_showToast) {
            emit showToast("Clipboard downloaded from server");
        }

        qDebug() << "ClipboardManager: Successfully received clipboard from server";
        return true;
    }

    return false;
}

void ClipboardManager::enableSmartSync(bool enabled)
{
    m_smartSyncEnabled = enabled;
    qDebug() << "ClipboardManager: Smart sync" << (enabled ? "enabled" : "disabled");
}

bool ClipboardManager::isSmartSyncEnabled() const
{
    return m_smartSyncEnabled;
}

bool ClipboardManager::isClipboardSyncSupported() const
{
    QMutexLocker locker(&m_stateMutex);
    return m_computer && m_http;
}

void ClipboardManager::onStreamStarted()
{
    if (m_smartSyncEnabled) {
        qDebug() << "ClipboardManager: Stream started, uploading clipboard";
        sendClipboard(false);
    }
}

void ClipboardManager::onStreamResumed()
{
    if (m_smartSyncEnabled) {
        qDebug() << "ClipboardManager: Stream resumed, uploading clipboard";
        sendClipboard(false);
    }
}

void ClipboardManager::onFocusLost()
{
    if (m_smartSyncEnabled && m_bidirectionalSync) {
        qDebug() << "ClipboardManager: Focus lost, downloading clipboard";
        getClipboard();
    }
}

void ClipboardManager::setMaxClipboardSize(int maxSize)
{
    m_maxClipboardSize = maxSize;
}

int ClipboardManager::getMaxClipboardSize() const
{
    return m_maxClipboardSize;
}

void ClipboardManager::setBidirectionalSync(bool enabled)
{
    if (m_bidirectionalSync != enabled) {
        m_bidirectionalSync = enabled;
        
        // Save to persistent settings
        auto settings = ArtemisSettings::instance();
        settings->setClipboardSyncBidirectional(enabled);
        settings->save();
        
        emit bidirectionalSyncChanged();
        qDebug() << "ClipboardManager: Bidirectional sync changed to" << enabled;
    }
}

bool ClipboardManager::isBidirectionalSyncEnabled() const
{
    return m_bidirectionalSync;
}

void ClipboardManager::setShowToast(bool enabled)
{
    m_showToast = enabled;
}

bool ClipboardManager::shouldShowToast() const
{
    return m_showToast;
}

void ClipboardManager::setHideContent(bool enabled)
{
    m_hideContent = enabled;
}

bool ClipboardManager::shouldHideContent() const
{
    return m_hideContent;
}

void ClipboardManager::onClipboardChanged()
{
    // Invalidate stale provenance even while a transfer is busy, so an
    // intervening clipboard replacement is not missed.
    refreshClipboardProvenance();
    {
        QMutexLocker locker(&m_stateMutex);
        if (m_syncInProgress) {
            return; // Ignore changes during sync
        }
    }

    QString content = getClipboardContent(false);
    if (!content.isNull() && !isOwnClipboardChange(content)) {
        emit clipboardContentChanged();

        // Auto-upload if smart sync is enabled
        if (m_smartSyncEnabled) {
            sendClipboard(false);
        }
    }
}

QString ClipboardManager::getClipboardContent(bool force)
{
    refreshClipboardProvenance();
    const QMimeData *mimeData = m_clipboard->mimeData();
    if (!mimeData || !mimeData->hasText()) {
        return QString();
    }

    QString text = mimeData->text();

    // Check size limit
    if (text.size() > m_maxClipboardSize) {
        qWarning() << "ClipboardManager: Clipboard content too large:" << text.size() << "bytes";
        return QString();
    }

    // Check if this is our own content (loop prevention)
    if (!force && isOwnClipboardChange(text)) {
        qDebug() << "ClipboardManager: Ignoring own clipboard change";
        return QString();
    }
    if (force && isRemoteClipboardContent(text)) {
        qDebug() << "ClipboardManager: Refusing explicit upload of host-sourced clipboard text";
        return QString();
    }

    return text;
}

bool ClipboardManager::setClipboardContent(const QString &content, quint64 generation)
{
    if (content.isEmpty()) {
        return false;
    }

    QMutexLocker writeLocker(&m_clipboardWriteMutex);
    {
        QMutexLocker locker(&m_stateMutex);
        if (generation != m_connectionGeneration) {
            return false;
        }
        m_syncInProgress = true;
        markAsOwnContentLocked(content);
        markAsRemoteContentLocked(content);
    }

    // Set clipboard content
    QMimeData *mimeData = new QMimeData();
    mimeData->setText(content);

    if (m_hideContent) {
        // Mark as sensitive (matches Android behavior)
        mimeData->setData("application/x-qt-windows-mime;value=\"Clipboard Viewer Format\"", QByteArray());
    }

    m_clipboard->setMimeData(mimeData);

    {
        QMutexLocker locker(&m_stateMutex);
        if (generation == m_connectionGeneration) {
            m_lastReceivedContent = content;
            m_syncInProgress = false;
        }
    }

    qDebug() << "ClipboardManager: Set clipboard content (" << content.size() << " chars)";
    return true;
}

bool ClipboardManager::isRemoteClipboardContent(const QString &content)
{
    const QString hash = generateContentHash(content);
    QMutexLocker locker(&m_stateMutex);
    return (!m_lastReceivedContent.isEmpty() && content == m_lastReceivedContent) ||
           m_remoteContentHashes.contains(hash);
}

bool ClipboardManager::isOwnClipboardChange(const QString &content)
{
    QString hash = generateContentHash(content);
    QMutexLocker locker(&m_stateMutex);
    if (m_ownContentHashes.contains(hash) || m_remoteContentHashes.contains(hash) ||
        content == m_lastReceivedContent || content == m_lastSentContent) {
        return true;
    }
    if (!m_lastReceivedContent.isEmpty() || !m_lastSentContent.isEmpty()) {
        // A different value is now on the clipboard; stop suppressing the old values.
        m_lastReceivedContent.clear();
        m_lastSentContent.clear();
    }
    return false;
}

void ClipboardManager::markAsOwnContentLocked(const QString &content)
{
    const QString hash = generateContentHash(content);
    m_ownContentHashes.removeAll(hash);
    m_ownContentHashes.append(hash);

    // Keep only last 10 hashes to prevent memory growth
    if (m_ownContentHashes.size() > 10) {
        m_ownContentHashes.removeFirst();
    }
}

void ClipboardManager::markAsRemoteContentLocked(const QString &content)
{
    const QString hash = generateContentHash(content);
    // Move a re-received value to the newest position so the oldest-entry
    // eviction policy keeps the most recently fetched host text protected.
    m_remoteContentHashes.removeAll(hash);
    m_remoteContentHashes.append(hash);

    // Keep a bounded history so clipboard-history restores of recent
    // host-sourced text are still recognized after a live rebind.
    if (m_remoteContentHashes.size() > 32) {
        m_remoteContentHashes.removeFirst();
    }
}

QString ClipboardManager::generateContentHash(const QString &content)
{
    QCryptographicHash hash(QCryptographicHash::Sha256);
    hash.addData(content.toUtf8());
    return hash.result().toHex();
}

bool ClipboardManager::sendClipboardToServer(const QString &content, quint64 generation)
{
    NvComputer* computer;
    quint64 historyClearGeneration;
    {
        QMutexLocker locker(&m_stateMutex);
        if (!m_http || !m_computer || content.isEmpty() || generation != m_connectionGeneration) {
            return false;
        }
        computer = m_computer;
        historyClearGeneration = m_historyClearGeneration;
        m_syncInProgress = true;
    }

    emit clipboardSyncStarted();

    // On Linux the session's NvHTTP lives on the streaming thread, which runs no Qt
    // event loop, while uploads are triggered from the GUI thread. A cross-thread
    // QNetworkAccessManager never gets its sslErrors handled and the TLS handshake
    // fails, so use a client owned by the calling thread.
    const auto endpoint = endpointOf(computer);
    NvHTTP http(endpoint.address, endpoint.httpsPort, endpoint.serverCert);
    bool success = http.sendClipboardContent(content);

    bool current;
    {
        QMutexLocker locker(&m_stateMutex);
        current = (generation == m_connectionGeneration);
        if (current) {
            m_syncInProgress = false;
        }
    }

    bool clipboardMatches = false;
    if (current && success && m_clipboard && QThread::currentThread() == m_clipboard->thread()) {
        const QMimeData *mimeData = m_clipboard->mimeData();
        clipboardMatches = mimeData && mimeData->hasText() && mimeData->text() == content;
    }

    bool lateSuccess = !current && success;
    if (current) {
        QMutexLocker locker(&m_stateMutex);
        if (generation == m_connectionGeneration) {
            if (success) {
                // Record the successful upload in duplicate-suppression history
                // regardless of what the clipboard holds now; only mark it as the
                // current value when it is still on the clipboard.
                markAsOwnContentLocked(content);
                if (clipboardMatches) {
                    m_lastSentContent = content;
                } else if (m_lastSentContent == content) {
                    m_lastSentContent.clear();
                }
            }
        } else {
            current = false;
            lateSuccess = success;
        }
    }

    if (lateSuccess) {
        // Preserve duplicate-suppression bookkeeping across a live handoff
        // without touching the successor's busy state or user notifications.
        // Do not restore history if teardown cleared it while the upload was pending.
        QMutexLocker locker(&m_stateMutex);
        if (m_connected && m_historyClearGeneration == historyClearGeneration) {
            markAsOwnContentLocked(content);
        }
    }

    if (!current) {
        qDebug() << "ClipboardManager: Discarding upload result from a previous session";
        return false;
    }

    if (success) {
        emit clipboardSyncCompleted();

        if (m_showToast) {
            emit showToast("Clipboard uploaded to server");
        }

        qDebug() << "ClipboardManager: Successfully sent clipboard to server";
        return true;
    } else {
        emit clipboardSyncFailed("Failed to send clipboard to server");
        qWarning() << "ClipboardManager: Failed to send clipboard to server";
        return false;
    }
}

QString ClipboardManager::getClipboardFromServer(quint64 generation)
{
    NvComputer* computer;
    {
        QMutexLocker locker(&m_stateMutex);
        if (!m_http || !m_computer || generation != m_connectionGeneration) {
            return QString();
        }
        computer = m_computer;
        m_syncInProgress = true;
    }

    emit clipboardSyncStarted();

    // Same thread affinity issue as in sendClipboardToServer()
    const auto endpoint = endpointOf(computer);
    NvHTTP http(endpoint.address, endpoint.httpsPort, endpoint.serverCert);
    QString content = http.getClipboardContent();

    bool current;
    {
        QMutexLocker locker(&m_stateMutex);
        current = (generation == m_connectionGeneration);
        if (current) {
            m_syncInProgress = false;
        }
    }

    if (!current) {
        qDebug() << "ClipboardManager: Discarding download result from a previous session";
        return QString();
    }

    if (!content.isEmpty()) {
        return content;
    } else {
        emit clipboardSyncFailed("Failed to get clipboard from server");
        qWarning() << "ClipboardManager: Failed to get clipboard from server";
        return QString();
    }
}

// Property setters
void ClipboardManager::setEnabled(bool enabled)
{
    if (m_enabled != enabled) {
        m_enabled = enabled;
        
        // Enable/disable smart sync when clipboard sync is enabled/disabled
        enableSmartSync(enabled);
        
        // Save to persistent settings
        auto settings = ArtemisSettings::instance();
        settings->setClipboardSyncEnabled(enabled);
        settings->save();
        
        emit enabledChanged();
        qDebug() << "ClipboardManager: Enabled changed to" << enabled << "(smart sync:" << (enabled ? "enabled" : "disabled") << ")";
    }
}

void ClipboardManager::setTextOnlyMode(bool textOnly)
{
    if (m_textOnlyMode != textOnly) {
        m_textOnlyMode = textOnly;
        emit textOnlyModeChanged();
        qDebug() << "ClipboardManager: Text-only mode changed to" << textOnly;
    }
}

void ClipboardManager::setMaxContentSizeMB(int sizeMB)
{
    if (m_maxContentSizeMB != sizeMB) {
        m_maxContentSizeMB = sizeMB;
        m_maxClipboardSize = sizeMB * 1024 * 1024; // Convert to bytes
        
        // Save to persistent settings
        auto settings = ArtemisSettings::instance();
        settings->setClipboardSyncMaxSize(m_maxClipboardSize);
        settings->save();
        
        emit maxContentSizeMBChanged();
        qDebug() << "ClipboardManager: Max content size changed to" << sizeMB << "MB";
    }
}

void ClipboardManager::setShowNotifications(bool show)
{
    if (m_showNotifications != show) {
        m_showNotifications = show;
        m_showToast = show; // Sync with internal setting
        emit showNotificationsChanged();
        qDebug() << "ClipboardManager: Show notifications changed to" << show;
    }
}