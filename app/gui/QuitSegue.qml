import QtQuick 2.0
import QtQuick.Controls 2.2

import ComputerManager 1.0
import Session 1.0

Item {
    id: quitSegue

    property string appName
    property var quitRunningAppFn
    property var quitResultFn
    property var replacementSessionFn
    property Session nextSession : null
    property string nextAppName : ""
    property int requestId: 0
    property bool quitSucceeded : false
    property bool quitFailed : false
    property string quitError : ""
    property bool completionConnected : false
    property bool replacementFetchInFlight : false

    property string stageText : qsTr("Quitting %1...").arg(appName)

    function ownsActivePage()
    {
        return StackView.status === StackView.Active && stackView.currentItem === quitSegue
    }

    function dismissIfOwned()
    {
        // A CLI session shift can push StreamSegue before this completion
        // handler runs; never pop a page this QuitSegue no longer owns.
        if (ownsActivePage()) {
            stackView.pop()
        }
    }

    function continueAfterQuit()
    {
        if (replacementFetchInFlight || !ownsActivePage()) {
            return
        }
        if (nextSession === null) {
            dismissIfOwned()
            return
        }

        // If we're supposed to launch another game after this, reacquire the
        // exact replacement against current catalog authority before launch.
        if (replacementSessionFn) {
            var pendingRequestId = requestId
            replacementFetchInFlight = true
            var refreshedSession = replacementSessionFn()
            replacementFetchInFlight = false
            if (requestId === 0 || requestId !== pendingRequestId ||
                    !ownsActivePage()) {
                // The callback pumped events and the page was covered (for
                // example by Settings) or the request was superseded. Keep
                // quitSucceeded so activation can resume without re-quitting.
                return
            }
            if (!refreshedSession) {
                errorDialog.text = qsTr("Unable to launch %1 after quitting because the application list could not be verified. Please try again.").arg(nextAppName)
                errorDialog.open()
                console.error(errorDialog.text)
                dismissIfOwned()
                return
            }
            nextSession = refreshedSession
        }
        var component = Qt.createComponent("StreamSegue.qml")
        var segue = component.createObject(stackView, {"appName": nextAppName, "session": nextSession})
        stackView.replace(segue)
    }

    function quitAppCompleted(completedRequestId, error)
    {
        if (requestId === 0 || completedRequestId !== requestId) {
            return
        }
        if (ComputerManager.isApplicationShuttingDown()) {
            return
        }

        // Display a failed dialog if we got an error
        if (error !== undefined) {
            if (!ownsActivePage()) {
                quitFailed = true
                quitError = error
                return
            }
            errorDialog.text = error
            errorDialog.open()
            console.error(error)
            dismissIfOwned()
            return
        }

        quitSucceeded = true
        continueAfterQuit()
    }

    StackView.onActivated: {
        if (ComputerManager.isApplicationShuttingDown()) {
            return
        }
        // Hide the toolbar before we start loading
        toolBar.visible = false

        // Keep the completion connection across deactivation so a quit that
        // finishes while Settings is open still records its terminal result.
        if (!completionConnected) {
            ComputerManager.quitAppCompleted.connect(quitAppCompleted)
            completionConnected = true
        }

        if (quitSucceeded) {
            // Quit already completed while this page was covered. Do not
            // start another quit request; resume the replacement continuation.
            continueAfterQuit()
            return
        }
        if (quitFailed) {
            var pendingError = quitError
            quitFailed = false
            quitError = ""
            errorDialog.text = pendingError
            errorDialog.open()
            console.error(pendingError)
            dismissIfOwned()
            return
        }
        if (requestId !== 0) {
            // A quit request is still in flight. Keep waiting for its retained
            // terminal result instead of superseding it with a new request.
            if (quitResultFn) {
                var pendingResult = quitResultFn(requestId)
                if (pendingResult && pendingResult.completed) {
                    quitAppCompleted(requestId, pendingResult.hasError ? pendingResult.error : undefined)
                }
            }
            return
        }

        // Start the quit operation if requested
        if (quitRunningAppFn) {
            requestId = quitRunningAppFn()
            if (requestId === 0) {
                errorDialog.text = qsTr("Unable to quit %1 because the quit request could not be started.").arg(appName)
                errorDialog.open()
                console.error(errorDialog.text)
                dismissIfOwned()
                return
            }
            if (quitResultFn) {
                var result = quitResultFn(requestId)
                if (result && result.completed) {
                    quitAppCompleted(requestId, result.hasError ? result.error : undefined)
                }
            }
        }
    }

    StackView.onDeactivating: {
        // Show the toolbar again
        toolBar.visible = true
    }

    Component.onDestruction: {
        if (completionConnected) {
            ComputerManager.quitAppCompleted.disconnect(quitAppCompleted)
            completionConnected = false
        }
    }

    Row {
        anchors.centerIn: parent
        spacing: 5

        BusyIndicator {
            id: stageSpinner
        }

        Label {
            id: stageLabel
            height: stageSpinner.height
            text: stageText
            font.pointSize: 20
            verticalAlignment: Text.AlignVCenter

            wrapMode: Text.Wrap
        }
    }

    ErrorMessageDialog {
        id: errorDialog
    }
}
