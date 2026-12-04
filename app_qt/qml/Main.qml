// Main.qml — HoloNet main window, fully Material You.
import QtQuick
import QtQuick.Controls
import QtQuick.Controls.Material
import QtQuick.Layouts
import HoloNet 1.0

ApplicationWindow {
    id: win
    width: 460
    height: 700
    minimumWidth: 360
    minimumHeight: 520
    visible: true
    title: "HoloNet"

    property bool dark: Theme.themeMode === "dark" ||
                       (Theme.themeMode === "system" && systemDark)
    property var roles: dark ? Theme.dark : Theme.light
    property string state: "disconnected"
    property int navIndex: 0

    color: roles["background"]

    onRolesChanged: {
        Material.theme = dark ? Material.Dark : Material.Light
        Material.accent = roles["primary"]
        Material.background = roles["background"]
        Material.foreground = roles["onSurface"]
        Material.primary = roles["primary"]
    }

    Connections {
        target: Ipc
        function onEvent(name, payload) {
            if (name === "state.changed") {
                try { win.state = JSON.parse(payload)["state"] || win.state; } catch (e) {}
            }
        }
    }

    ColumnLayout {
        anchors.fill: parent
        spacing: 0

        Rectangle {
            Layout.fillWidth: true
            Layout.preferredHeight: 104
            color: roles["surfaceContainer"]
            ColumnLayout {
                anchors.fill: parent
                anchors.margins: 20
                spacing: 2
                Label {
                    text: "HoloNet"
                    font.pixelSize: 30
                    font.bold: true
                    color: roles["onSurface"]
                }
                Label {
                    text: "Material You · " + Theme.seedHex
                    font.pixelSize: 12
                    color: roles["onSurfaceVariant"]
                }
            }
        }

        StackLayout {
            Layout.fillWidth: true
            Layout.fillHeight: true
            currentIndex: win.navIndex

            Item {
                ColumnLayout {
                    anchors.centerIn: parent
                    width: Math.min(parent.width - 32, 420)
                    spacing: 18

                    Rectangle {
                        Layout.alignment: Qt.AlignHCenter
                        width: 176
                        height: 176
                        radius: width / 2
                        color: win.state === "connected" ? roles["primary"] : roles["primaryContainer"]
                        Column {
                            anchors.centerIn: parent
                            spacing: 4
                            Label {
                                anchors.horizontalCenter: parent.horizontalCenter
                                text: "HOLO"
                                font.pixelSize: 26
                                font.bold: true
                                color: win.state === "connected" ? roles["onPrimary"] : roles["onPrimaryContainer"]
                            }
                            Label {
                                anchors.horizontalCenter: parent.horizontalCenter
                                text: win.state.toUpperCase()
                                font.pixelSize: 11
                                color: win.state === "connected" ? roles["onPrimary"] : roles["onPrimaryContainer"]
                            }
                        }
                        MouseArea {
                            anchors.fill: parent
                            Accessible.name: "Toggle connection"
                            Accessible.role: Accessible.Button
                            onClicked: {
                                if (win.state === "connected")
                                    Ipc.request("session.disconnect", {}, function(r){})
                                else
                                    Ipc.request("session.connect", {"profileId": ""}, function(r){})
                            }
                        }
                    }

                    Rectangle {
                        Layout.fillWidth: true
                        Layout.maximumWidth: 420
                        Layout.alignment: Qt.AlignHCenter
                        Layout.preferredHeight: 64
                        radius: Theme.shapeMedium
                        color: roles["surfaceContainerLow"]
                        RowLayout {
                            anchors.fill: parent
                            anchors.margins: 12
                            spacing: 10
                            Rectangle { width: 10; height: 10; radius: 5; color: roles["tertiary"] }
                            Label {
                                text: win.state === "connected" ? "Tunnel active" : "Disconnected"
                                color: roles["onSurface"]
                            }
                            Item { Layout.fillWidth: true }
                            Label {
                                text: "engine: core"
                                color: roles["onSurfaceVariant"]
                                font.pixelSize: 11
                            }
                        }
                    }
                }
            }

            Item {
                Flickable {
                    anchors.fill: parent
                    contentWidth: width
                    contentHeight: settingsColumn.implicitHeight + 40
                    clip: true

                    ColumnLayout {
                        id: settingsColumn
                        x: Math.max(20, (parent.width - width) / 2)
                        y: 20
                        width: Math.min(Math.max(0, parent.width - 40), 720)
                        spacing: 14

                        Label {
                            text: "Settings"
                            font.pixelSize: 26
                            font.bold: true
                            color: roles["onSurface"]
                        }
                        Label {
                            text: "Appearance"
                            font.pixelSize: 20
                            font.bold: true
                            color: roles["onSurface"]
                        }
                        Label {
                            text: "Choose how HoloNet looks. Your seed color is shared across platforms."
                            color: roles["onSurfaceVariant"]
                            font.pixelSize: 13
                            Layout.fillWidth: true
                            wrapMode: Text.WordWrap
                        }

                        Rectangle {
                            Layout.fillWidth: true
                            Layout.preferredHeight: 126
                            radius: Theme.shapeMedium
                            color: roles["surfaceContainerLow"]
                            ColumnLayout {
                                anchors.fill: parent
                                anchors.margins: 14
                                spacing: 8
                                Label {
                                    text: "Theme mode"
                                    color: roles["onSurface"]
                                    font.bold: true
                                }
                                ButtonGroup { id: modeGroup }
                                RowLayout {
                                    Layout.fillWidth: true
                                    RadioButton {
                                        Layout.fillWidth: true
                                        text: "System"
                                        ButtonGroup.group: modeGroup
                                        checked: Theme.themeMode === "system"
                                        onClicked: Theme.themeMode = "system"
                                    }
                                    RadioButton {
                                        Layout.fillWidth: true
                                        text: "Light"
                                        ButtonGroup.group: modeGroup
                                        checked: Theme.themeMode === "light"
                                        onClicked: Theme.themeMode = "light"
                                    }
                                    RadioButton {
                                        Layout.fillWidth: true
                                        text: "Dark"
                                        ButtonGroup.group: modeGroup
                                        checked: Theme.themeMode === "dark"
                                        onClicked: Theme.themeMode = "dark"
                                    }
                                }
                            }
                        }

                        Rectangle {
                            Layout.fillWidth: true
                            Layout.preferredHeight: 82
                            radius: Theme.shapeMedium
                            color: roles["surfaceContainerLow"]
                            RowLayout {
                                anchors.fill: parent
                                anchors.margins: 14
                                spacing: 12
                                ColumnLayout {
                                    Layout.fillWidth: true
                                    Label {
                                        text: "Dynamic color"
                                        color: roles["onSurface"]
                                        font.bold: true
                                    }
                                    Label {
                                        text: "Android 12+ wallpaper colors when available."
                                        color: roles["onSurfaceVariant"]
                                        font.pixelSize: 11
                                        wrapMode: Text.WordWrap
                                        Layout.fillWidth: true
                                    }
                                }
                                Switch {
                                    checked: Theme.dynamicColor
                                    onToggled: Theme.dynamicColor = checked
                                }
                            }
                        }

                        Label {
                            text: "Seed color · 10 pastels"
                            color: roles["onSurface"]
                            font.bold: true
                        }
                        Label {
                            text: "Choose a pastel seed or create a custom color."
                            color: roles["onSurfaceVariant"]
                            font.pixelSize: 12
                            wrapMode: Text.WordWrap
                            Layout.fillWidth: true
                        }
                        Flow {
                            Layout.fillWidth: true
                            spacing: 12
                            Repeater {
                                model: [
                                    { name: "Soft rose", hex: "#FFB3BA" },
                                    { name: "Peach", hex: "#FFDFBA" },
                                    { name: "Butter", hex: "#FFFFBA" },
                                    { name: "Mint", hex: "#BAFFC9" },
                                    { name: "Sky", hex: "#BAE1FF" },
                                    { name: "Periwinkle", hex: "#C7CEEA" },
                                    { name: "Lavender", hex: "#D7BAFF" },
                                    { name: "Lilac", hex: "#F1CBFF" },
                                    { name: "Seafoam", hex: "#B5EAD7" },
                                    { name: "Ice", hex: "#C1F0F6" }
                                ]
                                Rectangle {
                                    width: 44
                                    height: 44
                                    radius: 22
                                    color: modelData.hex
                                    border.width: Theme.seedHex.toUpperCase() === modelData.hex.toUpperCase() ? 3 : 0
                                    border.color: roles["primary"]
                                    MouseArea {
                                        anchors.fill: parent
                                        Accessible.name: "Choose " + modelData.name + " pastel seed color " + modelData.hex
                                        Accessible.role: Accessible.Button
                                        onClicked: Theme.seedHex = modelData.hex
                                    }
                                }
                            }
                        }
                        Button {
                            text: "Choose a custom color"
                            Layout.fillWidth: true
                            onClicked: {
                                customColorDialog.hexText = Theme.seedHex
                                customColorDialog.open()
                            }
                        }
                        Label {
                            text: "Changes apply to HoloNet on every platform."
                            color: roles["onSurfaceVariant"]
                            font.pixelSize: 11
                            Layout.fillWidth: true
                            wrapMode: Text.WordWrap
                        }
                    }
                }
            }

            Item {
                Label {
                    anchors.centerIn: parent
                    width: parent.width - 40
                    text: "Servers\nImport a link or refresh providers."
                    wrapMode: Text.WordWrap
                    horizontalAlignment: Text.AlignHCenter
                    color: roles["onSurfaceVariant"]
                }
            }
        }
    }

    Dialog {
        id: customColorDialog
        modal: true
        title: "Choose a custom color"
        width: 320
        property real hue: 0
        property real saturation: 0.75
        property string hexText: Theme.seedHex
        property bool validHex: /^#?[0-9a-fA-F]{6}$/.test(hexText)

        function hsvColor(h, s, v) {
            var sector = ((h % 1) + 1) % 1 * 6
            var chroma = v * s
            var x = chroma * (1 - Math.abs(sector % 2 - 1))
            var offset = v - chroma
            var rgb
            if (sector < 1) rgb = [chroma, x, 0]
            else if (sector < 2) rgb = [x, chroma, 0]
            else if (sector < 3) rgb = [0, chroma, x]
            else if (sector < 4) rgb = [0, x, chroma]
            else if (sector < 5) rgb = [x, 0, chroma]
            else rgb = [chroma, 0, x]
            return Qt.rgba(rgb[0] + offset, rgb[1] + offset, rgb[2] + offset, 1)
        }

        function hexColor(color) {
            function part(value) {
                var text = Math.round(value * 255).toString(16).toUpperCase()
                return text.length < 2 ? "0" + text : text
            }
            return "#" + part(color.r) + part(color.g) + part(color.b)
        }

        function syncWheelFromHex() {
            if (!validHex) return
            var color = Qt.color(hexText)
            hue = color.hsvHue < 0 ? 0 : color.hsvHue
            saturation = color.hsvSaturation
            colorWheel.requestPaint()
        }

        function pickAt(x, y) {
            var dx = x - colorWheel.width / 2
            var dy = y - colorWheel.height / 2
            var radius = colorWheel.width / 2 - 12
            hue = ((Math.atan2(dy, dx) / (2 * Math.PI)) + 1) % 1
            saturation = Math.min(1, Math.sqrt(dx * dx + dy * dy) / radius)
            hexText = hexColor(hsvColor(hue, saturation, 1))
            colorWheel.requestPaint()
        }

        onOpened: syncWheelFromHex()
        onHueChanged: colorWheel.requestPaint()
        onSaturationChanged: colorWheel.requestPaint()
        onHexTextChanged: colorWheel.requestPaint()

        contentItem: ColumnLayout {
            spacing: 12
            Label {
                text: "Drag on the wheel or enter a hex value."
                color: roles["onSurfaceVariant"]
                wrapMode: Text.WordWrap
                Layout.fillWidth: true
            }
            Canvas {
                id: colorWheel
                Layout.alignment: Qt.AlignHCenter
                Layout.preferredWidth: 232
                Layout.preferredHeight: 232
                onPaint: {
                    var ctx = getContext("2d")
                    ctx.clearRect(0, 0, width, height)
                    var cx = width / 2
                    var cy = height / 2
                    var radius = width / 2 - 12
                    var segments = 72
                    for (var i = 0; i < segments; ++i) {
                        var start = i * 2 * Math.PI / segments
                        var end = (i + 1) * 2 * Math.PI / segments
                        ctx.beginPath()
                        ctx.moveTo(cx, cy)
                        ctx.arc(cx, cy, radius, start, end)
                        ctx.closePath()
                        ctx.fillStyle = customColorDialog.hsvColor(i / segments, 1, 1)
                        ctx.fill()
                    }
                    var fade = ctx.createRadialGradient(cx, cy, 0, cx, cy, radius)
                    fade.addColorStop(0, "rgba(255,255,255,1)")
                    fade.addColorStop(1, "rgba(255,255,255,0)")
                    ctx.beginPath()
                    ctx.arc(cx, cy, radius, 0, 2 * Math.PI)
                    ctx.fillStyle = fade
                    ctx.fill()
                    var angle = customColorDialog.hue * 2 * Math.PI
                    var markerRadius = customColorDialog.saturation * radius
                    var mx = cx + Math.cos(angle) * markerRadius
                    var my = cy + Math.sin(angle) * markerRadius
                    ctx.beginPath()
                    ctx.arc(mx, my, 9, 0, 2 * Math.PI)
                    ctx.fillStyle = "white"
                    ctx.fill()
                    ctx.lineWidth = 2
                    ctx.strokeStyle = "#25232A"
                    ctx.stroke()
                }
                MouseArea {
                    anchors.fill: parent
                    onPressed: customColorDialog.pickAt(mouse.x, mouse.y)
                    onPositionChanged: if (pressed) customColorDialog.pickAt(mouse.x, mouse.y)
                }
            }
            TextField {
                Layout.fillWidth: true
                placeholderText: "Hex color · #RRGGBB"
                text: customColorDialog.hexText
                onTextEdited: {
                    customColorDialog.hexText = text
                    customColorDialog.syncWheelFromHex()
                }
            }
        }
        footer: RowLayout {
            spacing: 8
            Item { Layout.fillWidth: true }
            Button { text: "Cancel"; onClicked: customColorDialog.close() }
            Button {
                text: "Apply"
                enabled: customColorDialog.validHex
                onClicked: {
                    Theme.seedHex = customColorDialog.hexText.charAt(0) === "#"
                        ? customColorDialog.hexText : "#" + customColorDialog.hexText
                    customColorDialog.close()
                }
            }
        }
    }

    footer: TabBar {
        currentIndex: win.navIndex
        onCurrentIndexChanged: win.navIndex = currentIndex
        TabButton { text: "Home" }
        TabButton { text: "Settings" }
        TabButton { text: "Servers" }
    }
}
