#include "boxartmanager.h"
#include "../path.h"

#include <QImageReader>
#include <QImageWriter>

namespace {

// The server-provided uniqueid is used as a directory name in the box-art
// cache. Restrict it to a conservative charset and bounded length so it
// cannot traverse outside the cache root. Valid NVIDIA UUIDs are hex digits
// and hyphens, so they pass unchanged.
bool isSafeCacheDirName(const QString& name)
{
    constexpr int MaxCacheDirNameLength = 128;
    if (name.isEmpty() || name.size() > MaxCacheDirNameLength) {
        return false;
    }
    if (name == "." || name == "..") {
        return false;
    }

    for (const QChar& ch : name) {
        const ushort u = ch.unicode();
        const bool isAsciiLetter = (u >= 'a' && u <= 'z') || (u >= 'A' && u <= 'Z');
        const bool isAsciiDigit = (u >= '0' && u <= '9');
        if (!isAsciiLetter && !isAsciiDigit && ch != '.' && ch != '_' && ch != '-') {
            return false;
        }
    }
    return true;
}

}  // namespace

BoxArtManager::BoxArtManager(QObject *parent) :
    QObject(parent),
    m_BoxArtDir(Path::getBoxArtCacheDir()),
    m_ThreadPool(this)
{
    // 4 is a good balance between fast loading for large
    // app grids and not crushing GFE with tons of requests
    // and causing UI jank from constantly stalling to decode
    // new images.
    m_ThreadPool.setMaxThreadCount(4);
    if (!m_BoxArtDir.exists()) {
        m_BoxArtDir.mkpath(".");
    }
}

QString
BoxArtManager::getFilePathForBoxArt(NvComputer* computer, int appId)
{
    if (computer == nullptr || !isSafeCacheDirName(computer->uuid)) {
        return QString();
    }

    QDir dir = m_BoxArtDir;

    // Create this computer's cache directory if it did not already exist
    if (!dir.mkpath(computer->uuid)) {
        return QString();
    }

    // Change to this computer's box art cache folder
    if (!dir.cd(computer->uuid)) {
        return QString();
    }

    // Try to open the cached file
    return dir.filePath(QString::number(appId) + ".png");
}

class NetworkBoxArtLoadTask : public QObject, public QRunnable
{
    Q_OBJECT

public:
    NetworkBoxArtLoadTask(BoxArtManager* boxArtManager, NvComputer* computer, NvApp& app)
        : m_Bam(boxArtManager),
          m_Computer(computer),
          m_App(app)
    {
        connect(this, &NetworkBoxArtLoadTask::boxArtFetchCompleted,
                boxArtManager, &BoxArtManager::handleBoxArtLoadComplete);
    }

signals:
    void boxArtFetchCompleted(NvComputer* computer, NvApp app, QUrl image);

private:
    void run()
    {
        QUrl image = m_Bam->loadBoxArtFromNetwork(m_Computer, m_App.id);
        if (image.isEmpty()) {
            // Give it another shot if it fails once
            image = m_Bam->loadBoxArtFromNetwork(m_Computer, m_App.id);
        }
        emit boxArtFetchCompleted(m_Computer, m_App, image);
    }

    BoxArtManager* m_Bam;
    NvComputer* m_Computer;
    NvApp m_App;
};

QUrl BoxArtManager::loadBoxArt(NvComputer* computer, NvApp& app)
{
    QString cachePath = getFilePathForBoxArt(computer, app.id);
    if (cachePath.isEmpty()) {
        return QUrl("qrc:/res/no_app_image.png");
    }

    // Try to open the cached file if it exists and contains data
    QFile cacheFile(cachePath);
    if (cacheFile.exists() && cacheFile.size() > 0) {
        return QUrl::fromLocalFile(cacheFile.fileName());
    }

    // If we get here, we need to fetch asynchronously.
    // Kick off a worker on our thread pool to do just that.
    NetworkBoxArtLoadTask* netLoadTask = new NetworkBoxArtLoadTask(this, computer, app);
    m_ThreadPool.start(netLoadTask);

    // Return the placeholder then we can notify the caller
    // later when the real image is ready.
    return QUrl("qrc:/res/no_app_image.png");
}

void BoxArtManager::deleteBoxArt(NvComputer* computer)
{
    if (computer == nullptr || !isSafeCacheDirName(computer->uuid)) {
        return;
    }

    QDir dir(Path::getBoxArtCacheDir());

    // Delete everything in this computer's box art directory
    if (dir.cd(computer->uuid)) {
        dir.removeRecursively();
    }
}

void BoxArtManager::handleBoxArtLoadComplete(NvComputer* computer, NvApp app, QUrl image)
{
    if (!image.isEmpty()) {
        emit boxArtLoadComplete(computer, app, image);
    }
}

QUrl BoxArtManager::loadBoxArtFromNetwork(NvComputer* computer, int appId)
{
    QString cachePath = getFilePathForBoxArt(computer, appId);
    if (cachePath.isEmpty()) {
        return QUrl();
    }

    NvHTTP http(computer);

    QImage image;
    try {
        image = http.getBoxArt(appId);
    } catch (...) {}

    // Cache the box art on disk if it loaded
    if (!image.isNull()) {
        if (image.save(cachePath)) {
            return QUrl::fromLocalFile(cachePath);
        }
        else {
            // A failed save() may leave a zero byte file. Make sure that's removed.
            QFile(cachePath).remove();
        }
    }

    return QUrl();
}

#include "boxartmanager.moc"
