// Main.kt — HoloNet macOS frontend (Compose Multiplatform), fully Material
// You: the shared Kotlin port of holo-theme drives a Compose Material 3
// theme from the user's seed; the daemon's `theme.get`/`settings.set` keep
// the seed in sync with the Flutter and Qt frontends.
package net.holonet.app

import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.gestures.detectDragGestures
import androidx.compose.foundation.gestures.detectTapGestures
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.window.Window
import androidx.compose.ui.window.Dialog
import androidx.compose.ui.window.application
import java.io.BufferedReader
import java.io.File
import java.io.InputStreamReader
import java.io.PrintWriter
import java.net.InetSocketAddress
import java.net.Socket
import kotlin.math.abs
import kotlin.math.atan2
import kotlin.math.cos
import kotlin.math.max
import kotlin.math.min
import kotlin.math.roundToInt
import kotlin.math.sin

// ---------------------------------------------------------------------------
// IPC (NDJSON JSON-RPC 2.0 — docs/IPC_API.md)
// ---------------------------------------------------------------------------

class HoloIpc {
    private var socket: Socket? = null
    private var writer: PrintWriter? = null
    private var reader: BufferedReader? = null
    private var nextId = 100

    fun connect(token: String, port: Int = 7977): Boolean = try {
        socket = Socket().apply { connect(InetSocketAddress("127.0.0.1", port), 5000) }
        writer = PrintWriter(socket!!.getOutputStream(), true)
        reader = BufferedReader(InputStreamReader(socket!!.getInputStream()))
        request("hello", """{"token":"$token"}""") != null
    } catch (t: Throwable) { false }

    fun request(method: String, paramsJson: String = "{}"): String? = try {
        val id = nextId++
        writer?.println("""{"jsonrpc":"2.0","id":$id,"method":"$method","params":$paramsJson}""")
        var line = reader?.readLine() ?: return null
        while (line.contains("\"method\":\"event\"")) line = reader?.readLine() ?: return null
        line
    } catch (t: Throwable) { null }

    fun close() { try { socket?.close() } catch (_: Throwable) {} }
}

// ---------------------------------------------------------------------------
// Material You state (seed persisted via the daemon; local fallback)
// ---------------------------------------------------------------------------

private const val DATA_DIR_SUFFIX = "/Library/Application Support/HoloNet"
private val SEED_PRESETS = listOf(
    "Soft rose" to "#FFB3BA",
    "Peach" to "#FFDFBA",
    "Butter" to "#FFFFBA",
    "Mint" to "#BAFFC9",
    "Sky" to "#BAE1FF",
    "Periwinkle" to "#C7CEEA",
    "Lavender" to "#D7BAFF",
    "Lilac" to "#F1CBFF",
    "Seafoam" to "#B5EAD7",
    "Ice" to "#C1F0F6",
)

fun main() {
    val dataDir = System.getProperty("user.home") + DATA_DIR_SUFFIX
    File(dataDir).mkdirs()
    val token = File("$dataDir/ipc-token").let { if (it.exists()) it.readText().trim() else "" }
    val ipc = HoloIpc()
    val connected = token.isNotEmpty() && ipc.connect(token)

    application {
        var osDark by remember { mutableStateOf(System.getProperty("apple.awt.UIElement") == null && isOsDark(dataDir)) }
        var themeMode by remember { mutableStateOf("system") }
        var seedHex by remember { mutableStateOf("#6750A4") }
        var dynamicColor by remember { mutableStateOf(true) }

        // Load the authoritative settings from the daemon.
        LaunchedEffect(connected) {
            if (connected) {
                val st = ipc.request("theme.get", """{"osTheme":"${if (osDark) "dark" else "light"}"}""")
                st?.let {
                    val seed = Regex(""""_seed":"(#[0-9a-fA-F]{6})"""").find(it)?.groupValues?.get(1)
                    val mode = Regex(""""_mode":"(\w+)"""").find(it)?.groupValues?.get(1)
                    if (seed != null) seedHex = seed
                    if (mode != null) themeMode = mode
                    val dynamic = Regex(""""_dynamic":"(true|false)"""").find(it)?.groupValues?.get(1)
                    if (dynamic != null) dynamicColor = dynamic == "true"
                }
            }
        }

        val dark = when (themeMode) { "dark" -> true; "light" -> false; else -> osDark }
        val seed = Argb.fromHex(seedHex) ?: Argb.DEFAULT
        val scheme = MaterialYouScheme.fromSeed(seed, if (dark) MaterialYouMode.DARK else MaterialYouMode.LIGHT)

        Window(onCloseRequest = { ipc.close(); exitApplication() }, title = "HoloNet") {
            HoloNetApp(
                scheme = scheme,
                dark = dark,
                seedHex = seedHex,
                themeMode = themeMode,
                dynamicColor = dynamicColor,
                onSeedChange = { hex ->
                    seedHex = hex
                    if (connected) {
                        ipc.request("settings.set", """{"values":{"seed_color":"$hex"}}""")
                    }
                },
                onThemeModeChange = { mode ->
                    themeMode = mode
                    if (connected) {
                        ipc.request("settings.set", """{"values":{"theme_mode":"$mode"}}""")
                    }
                },
                onDynamicColorChange = { enabled ->
                    dynamicColor = enabled
                    if (connected) {
                        ipc.request("settings.set", """{"values":{"dynamic_color":"$enabled"}}""")
                    }
                },
                ipcConnected = connected,
            )
        }
    }
}

// macOS dark-mode detection (defaults read).
private fun isOsDark(dataDir: String): Boolean = try {
    val p = ProcessBuilder("defaults", "read", "-g", "AppleInterfaceStyle").start()
    p.inputStream.readBytes().toString(Charsets.UTF_8).trim().equals("Dark", ignoreCase = true)
} catch (t: Throwable) { false }

// ---------------------------------------------------------------------------
// Compose Material 3 UI from the Material You scheme
// ---------------------------------------------------------------------------

private fun Argb.toCompose() = Color(r, g, b, a)

private fun normalizeSeedHex(value: String): String? {
    val hex = value.trim().removePrefix("#")
    return if (hex.matches(Regex("[0-9a-fA-F]{6}"))) "#" + hex.uppercase() else null
}

@Composable
fun HoloNetApp(
    scheme: MaterialYouScheme,
    dark: Boolean,
    seedHex: String,
    themeMode: String,
    dynamicColor: Boolean,
    onSeedChange: (String) -> Unit,
    onThemeModeChange: (String) -> Unit,
    onDynamicColorChange: (Boolean) -> Unit,
    ipcConnected: Boolean,
) {
    val baseScheme = if (dark) darkColorScheme() else lightColorScheme()
    val cs = baseScheme.copy(
        primary = scheme.primary.toCompose(),
        onPrimary = scheme.onPrimary.toCompose(),
        primaryContainer = scheme.primaryContainer.toCompose(),
        onPrimaryContainer = scheme.onPrimaryContainer.toCompose(),
        secondary = scheme.secondary.toCompose(),
        onSecondary = scheme.onSecondary.toCompose(),
        secondaryContainer = scheme.secondaryContainer.toCompose(),
        onSecondaryContainer = scheme.onSecondaryContainer.toCompose(),
        tertiary = scheme.tertiary.toCompose(),
        onTertiary = scheme.onTertiary.toCompose(),
        tertiaryContainer = scheme.tertiaryContainer.toCompose(),
        onTertiaryContainer = scheme.onTertiaryContainer.toCompose(),
        error = scheme.error.toCompose(),
        onError = scheme.onError.toCompose(),
        errorContainer = scheme.errorContainer.toCompose(),
        onErrorContainer = scheme.onErrorContainer.toCompose(),
        background = scheme.background.toCompose(),
        onBackground = scheme.onBackground.toCompose(),
        surface = scheme.surface.toCompose(),
        onSurface = scheme.onSurface.toCompose(),
        surfaceVariant = scheme.surfaceVariant.toCompose(),
        onSurfaceVariant = scheme.onSurfaceVariant.toCompose(),
        outline = scheme.outline.toCompose(),
        outlineVariant = scheme.outlineVariant.toCompose(),
        inverseSurface = scheme.inverseSurface.toCompose(),
        inverseOnSurface = scheme.inverseOnSurface.toCompose(),
    )

    MaterialTheme(colorScheme = cs) {
        var selectedPage by remember { mutableStateOf(0) }
        var customSeed by remember(seedHex) { mutableStateOf(seedHex) }
        var showColorWheel by remember { mutableStateOf(false) }

        Row(Modifier.fillMaxSize()) {
            NavigationRail {
                NavigationRailItem(
                    selected = selectedPage == 0,
                    onClick = { selectedPage = 0 },
                    icon = { Text("⌂") },
                    label = { Text("Home") },
                    alwaysShowLabel = true,
                )
                NavigationRailItem(
                    selected = selectedPage == 1,
                    onClick = { selectedPage = 1 },
                    icon = { Text("⚙") },
                    label = { Text("Settings") },
                    alwaysShowLabel = true,
                )
            }

            Box(Modifier.weight(1f).fillMaxHeight()) {
                if (selectedPage == 0) {
                    Column(
                        Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(28.dp),
                        horizontalAlignment = Alignment.CenterHorizontally,
                    ) {
                        Text("HoloNet", fontSize = 32.sp, fontWeight = FontWeight.Bold)
                        Text(
                            if (ipcConnected) "daemon connected · Material You" else "offline · Material You (local seed)",
                            style = MaterialTheme.typography.labelLarge,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                        Spacer(Modifier.height(32.dp))
                        ConnectOrb(scheme)
                    }
                } else {
                    Box(Modifier.fillMaxSize(), contentAlignment = Alignment.TopCenter) {
                        Column(
                            Modifier.widthIn(max = 760.dp).fillMaxWidth().fillMaxHeight()
                                .verticalScroll(rememberScrollState()).padding(28.dp),
                        ) {
                            Text("Settings", fontSize = 28.sp, fontWeight = FontWeight.Bold)
                            Spacer(Modifier.height(20.dp))
                            Text("Appearance", style = MaterialTheme.typography.titleLarge, fontWeight = FontWeight.SemiBold)
                            Text(
                                "Choose how HoloNet looks. Your seed color is shared across platforms.",
                                style = MaterialTheme.typography.bodyMedium,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                            )
                            Spacer(Modifier.height(20.dp))

                            Text("Theme mode", style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.SemiBold)
                            Spacer(Modifier.height(8.dp))
                            Row(
                                Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()),
                                horizontalArrangement = Arrangement.spacedBy(8.dp),
                            ) {
                                listOf("system" to "System", "light" to "Light", "dark" to "Dark").forEach { (mode, label) ->
                                    FilterChip(
                                        selected = themeMode == mode,
                                        onClick = { onThemeModeChange(mode) },
                                        label = { Text(label) },
                                    )
                                }
                            }

                            Spacer(Modifier.height(20.dp))
                            Row(
                                Modifier.fillMaxWidth(),
                                verticalAlignment = Alignment.CenterVertically,
                            ) {
                                Column(Modifier.weight(1f)) {
                                    Text("Dynamic color", style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.SemiBold)
                                    Text(
                                        "Uses Android 12+ wallpaper colors when available.",
                                        style = MaterialTheme.typography.bodySmall,
                                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                                    )
                                }
                                Switch(checked = dynamicColor, onCheckedChange = onDynamicColorChange)
                            }

                            Spacer(Modifier.height(24.dp))
                            Text("Seed color · 10 pastels", style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.SemiBold)
                            Text(
                                "Choose a preset or enter a custom six-digit hex color.",
                                style = MaterialTheme.typography.bodyMedium,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                            )
                            Spacer(Modifier.height(12.dp))
                            Row(
                                Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()),
                                horizontalArrangement = Arrangement.spacedBy(10.dp),
                            ) {
                                SEED_PRESETS.forEach { (name, hex) ->
                                    val argb = Argb.fromHex(hex) ?: return@forEach
                                    val selected = seedHex.equals(hex, ignoreCase = true)
                                    Box(
                                        modifier = Modifier
                                            .size(42.dp)
                                            .clip(CircleShape)
                                            .background(argb.toCompose())
                                            .border(
                                                width = if (selected) 3.dp else 0.dp,
                                                color = MaterialTheme.colorScheme.primary,
                                                shape = CircleShape,
                                            )
                                            .semantics { contentDescription = "$name pastel seed color, $hex" }
                                            .clickable { onSeedChange(hex) },
                                    )
                                }
                            }
                            Spacer(Modifier.height(16.dp))
                            OutlinedButton(
                                onClick = { showColorWheel = true },
                                modifier = Modifier.fillMaxWidth(),
                            ) {
                                Text("Choose a custom color")
                            }
                            Spacer(Modifier.height(8.dp))
                            Row(
                                Modifier.fillMaxWidth(),
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.spacedBy(12.dp),
                            ) {
                                val normalizedSeed = normalizeSeedHex(customSeed)
                                OutlinedTextField(
                                    value = customSeed,
                                    onValueChange = { customSeed = it },
                                    label = { Text("Custom hex") },
                                    singleLine = true,
                                    isError = customSeed.isNotBlank() && normalizedSeed == null,
                                    modifier = Modifier.weight(1f),
                                )
                                Button(
                                    onClick = { normalizedSeed?.let(onSeedChange) },
                                    enabled = normalizedSeed != null,
                                ) {
                                    Text("Apply")
                                }
                            }
                            Text(
                                "Enter a hex value or choose on the color wheel. The seed updates HoloNet across platforms.",
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                            )
                        }
                    }
                }
            }
        }

        if (showColorWheel) {
            CustomColorDialog(
                initialHex = customSeed,
                onDismiss = { showColorWheel = false },
                onApply = { hex ->
                    customSeed = hex
                    onSeedChange(hex)
                    showColorWheel = false
                },
            )
        }
    }
}
@Composable
private fun ConnectOrb(scheme: MaterialYouScheme) {
    Surface(
        shape = CircleShape,
        color = scheme.primaryContainer.toCompose(),
        modifier = Modifier.size(180.dp),
    ) {
        Box(contentAlignment = Alignment.Center) {
            Column(horizontalAlignment = Alignment.CenterHorizontally) {
                Text("HOLO", fontSize = 26.sp, fontWeight = FontWeight.Bold, color = scheme.onPrimaryContainer.toCompose())
                Text(
                    "disconnected",
                    style = MaterialTheme.typography.labelLarge,
                    color = scheme.onPrimaryContainer.toCompose(),
                )
            }
        }
    }
}

@Composable
private fun CustomColorDialog(
    initialHex: String,
    onDismiss: () -> Unit,
    onApply: (String) -> Unit,
) {
    var hex by remember(initialHex) { mutableStateOf(initialHex) }
    var selectedColor by remember(initialHex) {
        mutableStateOf(colorFromHex(initialHex) ?: Color(0xFF6750A4))
    }
    val validColor = colorFromHex(hex)

    Dialog(onDismissRequest = onDismiss) {
        Surface(shape = MaterialTheme.shapes.extraLarge, color = MaterialTheme.colorScheme.surface) {
            Column(
                Modifier.widthIn(max = 360.dp).padding(24.dp).verticalScroll(rememberScrollState()),
                horizontalAlignment = Alignment.CenterHorizontally,
            ) {
                Text("Choose a custom color", style = MaterialTheme.typography.headlineSmall)
                Spacer(Modifier.height(8.dp))
                Text(
                    "Drag on the color wheel or enter a hex value.",
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                Spacer(Modifier.height(16.dp))
                ColorWheel(selectedColor) { color ->
                    selectedColor = color
                    hex = color.toHexString()
                }
                Spacer(Modifier.height(16.dp))
                OutlinedTextField(
                    value = hex,
                    onValueChange = { value ->
                        hex = value
                        colorFromHex(value)?.let { selectedColor = it }
                    },
                    label = { Text("Hex color") },
                    placeholder = { Text("#RRGGBB") },
                    singleLine = true,
                    isError = validColor == null,
                    modifier = Modifier.fillMaxWidth(),
                )
                Spacer(Modifier.height(20.dp))
                Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.End) {
                    TextButton(onClick = onDismiss) { Text("Cancel") }
                    Spacer(Modifier.width(8.dp))
                    Button(onClick = { validColor?.let { onApply(it.toHexString()) } }, enabled = validColor != null) {
                        Text("Apply")
                    }
                }
            }
        }
    }
}

@Composable
private fun ColorWheel(selectedColor: Color, onColorChanged: (Color) -> Unit) {
    val wheelColors = listOf(Color.Red, Color.Yellow, Color.Green, Color.Cyan, Color.Blue, Color.Magenta, Color.Red)
    Canvas(
        modifier = Modifier
            .size(232.dp)
            .pointerInput(Unit) {
                detectTapGestures { position ->
                    onColorChanged(colorAtWheelPosition(position, size.width.toFloat(), size.height.toFloat()))
                }
            }
            .pointerInput(Unit) {
                detectDragGestures(
                    onDragStart = { position ->
                        onColorChanged(colorAtWheelPosition(position, size.width.toFloat(), size.height.toFloat()))
                    },
                    onDrag = { change, _ ->
                        change.consume()
                        onColorChanged(colorAtWheelPosition(change.position, size.width.toFloat(), size.height.toFloat()))
                    },
                )
            },
    ) {
        val center = Offset(size.width / 2, size.height / 2)
        val radius = size.minDimension / 2 - 12.dp.toPx()
        drawCircle(brush = Brush.sweepGradient(wheelColors, center), radius = radius, center = center)
        drawCircle(
            brush = Brush.radialGradient(listOf(Color.White, Color.Transparent), center, radius),
            radius = radius,
            center = center,
        )
        drawCircle(color = Color.White.copy(alpha = .9f), radius = radius, center = center, style = Stroke(1.dp.toPx()))

        val hsv = selectedColor.toHsv()
        val angle = Math.toRadians(hsv.hue.toDouble())
        val marker = Offset(
            center.x + cos(angle).toFloat() * radius * hsv.saturation,
            center.y + sin(angle).toFloat() * radius * hsv.saturation,
        )
        drawCircle(Color.White, 10.dp.toPx(), marker)
        drawCircle(selectedColor, 8.dp.toPx(), marker)
        drawCircle(Color.Black, 8.dp.toPx(), marker, style = Stroke(1.5.dp.toPx()))
    }
}

private fun colorAtWheelPosition(position: Offset, width: Float, height: Float): Color {
    val center = Offset(width / 2, height / 2)
    val radius = min(width, height) / 2 - 12f
    val dx = position.x - center.x
    val dy = position.y - center.y
    val hue = ((Math.toDegrees(atan2(dy.toDouble(), dx.toDouble())) + 360.0) % 360.0).toFloat()
    val saturation = (kotlin.math.sqrt(dx * dx + dy * dy) / radius).coerceIn(0f, 1f)
    return hsvToColor(hue, saturation, 1f)
}

private data class HsvColor(val hue: Float, val saturation: Float, val value: Float)

private fun Color.toHsv(): HsvColor {
    val maximum = max(red, max(green, blue))
    val minimum = min(red, min(green, blue))
    val delta = maximum - minimum
    val hue = when {
        delta == 0f -> 0f
        maximum == red -> 60f * (((green - blue) / delta) % 6f)
        maximum == green -> 60f * (((blue - red) / delta) + 2f)
        else -> 60f * (((red - green) / delta) + 4f)
    }.let { if (it < 0f) it + 360f else it }
    return HsvColor(hue, if (maximum == 0f) 0f else delta / maximum, maximum)
}

private fun hsvToColor(hue: Float, saturation: Float, value: Float): Color {
    val sector = ((hue % 360f) + 360f) % 360f / 60f
    val chroma = value * saturation
    val x = chroma * (1f - abs(sector % 2f - 1f))
    val (red, green, blue) = when (sector.toInt()) {
        0 -> Triple(chroma, x, 0f)
        1 -> Triple(x, chroma, 0f)
        2 -> Triple(0f, chroma, x)
        3 -> Triple(0f, x, chroma)
        4 -> Triple(x, 0f, chroma)
        else -> Triple(chroma, 0f, x)
    }
    val offset = value - chroma
    return Color(red + offset, green + offset, blue + offset)
}

private fun colorFromHex(value: String): Color? {
    val hex = value.trim().removePrefix("#")
    if (!hex.matches(Regex("^[0-9a-fA-F]{6}$"))) return null
    return Color(
        red = hex.substring(0, 2).toInt(16) / 255f,
        green = hex.substring(2, 4).toInt(16) / 255f,
        blue = hex.substring(4, 6).toInt(16) / 255f,
    )
}

private fun Color.toHexString(): String = "#%02X%02X%02X".format(
    (red * 255).roundToInt().coerceIn(0, 255),
    (green * 255).roundToInt().coerceIn(0, 255),
    (blue * 255).roundToInt().coerceIn(0, 255),
)
