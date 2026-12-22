import QtQuick 2.0
import QtQuick.Controls 2.2

import ComputerManager 1.0
import Session 1.0

Item {
    property string appName
    property var quitRunningAppFn
    property var quitResultFn
    property Session nextSession : null
    property string nextAppName : ""
    property int requestId: 0

    property string stageText : qsTr("Quitting %1...").arg(appName)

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
            errorDialog.text = error
            errorDialog.open()
            console.error(error)
        }

        // If we're supposed to launch another game after this, do so now
        if (error === undefined && nextSession !== null) {
            var component = Qt.createComponent("StreamSegue.qml")
            var segue = component.createObject(stackView, {"appName": nextAppName, "session": nextSession})
            stackView.replace(segue)
        }
        else {
            // Exit this view
            stackView.pop()
        }
    }

    StackView.onActivated: {
        if (ComputerManager.isApplicationShuttingDown()) {
            return
        }
        // Hide the toolbar before we start loading
        toolBar.visible = false

        // Connect the quit completion signal
        ComputerManager.quitAppCompleted.connect(quitAppCompleted)

        // Start the quit operation if requested
        if (quitRunningAppFn) {
            requestId = 0
            requestId = quitRunningAppFn()
            if (requestId === 0) {
                errorDialog.text = qsTr("Unable to quit %1 because the quit request could not be started.").arg(appName)
                errorDialog.open()
                console.error(errorDialog.text)
                stackView.pop()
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

        // Disconnect the signal
        ComputerManager.quitAppCompleted.disconnect(quitAppCompleted)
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
