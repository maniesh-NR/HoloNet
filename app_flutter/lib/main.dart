// main.dart — HoloNet Flutter frontend, fully Material You.
//
// Dynamic color strategy (identical across all HoloNet frontends):
//  1. Android 12+ with dynamic color ON → the platform's Monet palette
//     (true wallpaper-derived Material You).
//  2. Otherwise → our own verified Material You engine (material_you.dart,
//     the Dart port of holo-theme) seeded from the user's seed color,
//     persisted in the daemon settings (`seed_color`).
//  3. The daemon's `theme.get` stays authoritative for the seed: changing
//     the seed here updates every HoloNet frontend on every OS.
//
// UI: M3 expressive — large top app bar, NavigationBar, FAB, filled+tonal
// buttons, cards on the surface-container scale, M3 switches, shape scale.
import 'dart:math' as math;

import 'package:flutter/material.dart';
import 'package:flutter/services.dart';

import 'ipc.dart';
import 'material_you.dart';

const _seedColorPresets = <_SeedColorPreset>[
  _SeedColorPreset('Soft rose', '#FFB3BA'),
  _SeedColorPreset('Peach', '#FFDFBA'),
  _SeedColorPreset('Butter', '#FFFFBA'),
  _SeedColorPreset('Mint', '#BAFFC9'),
  _SeedColorPreset('Sky', '#BAE1FF'),
  _SeedColorPreset('Periwinkle', '#C7CEEA'),
  _SeedColorPreset('Lavender', '#D7BAFF'),
  _SeedColorPreset('Lilac', '#F1CBFF'),
  _SeedColorPreset('Seafoam', '#B5EAD7'),
  _SeedColorPreset('Ice', '#C1F0F6'),
];

void main() => runApp(const HoloNetApp());

class HoloNetApp extends StatefulWidget {
  const HoloNetApp({super.key});
  @override
  State<HoloNetApp> createState() => _HoloNetAppState();
}

class _HoloNetAppState extends State<HoloNetApp> {
  Brightness _platformBrightness = Brightness.light;
  String _themeMode = 'system'; // system | dark | light
  String _seedHex = '#6750A4';
  bool _dynamicColor = true;
  Map<String, dynamic>? _dynamicDark; // Monet colors (Android 12+)
  Map<String, dynamic>? _dynamicLight;

  @override
  void initState() {
    super.initState();
    WidgetsBinding.instance.platformDispatcher.onPlatformBrightnessChanged = () {
      setState(() {
        _platformBrightness = WidgetsBinding.instance.platformDispatcher.platformBrightness;
      });
    };
    _loadSettings();
    _loadDynamicPalette();
  }

  Future<void> _loadSettings() async {
    // The daemon is the source of truth for the seed (KMP/Qt follow it too).
    // Offline fallback: local engine with the default seed.
    try {
      const token = String.fromEnvironment('HOLONET_TOKEN', defaultValue: '');
      final ipc = HoloIpc();
      await ipc.connect(token);
      final os = _platformBrightness == Brightness.dark ? 'dark' : 'light';
      final roles = await ipc.theme(os);
      setState(() {
        if (roles['_seed'] != null) _seedHex = roles['_seed']!;
        if (roles['_mode'] != null) _themeMode = roles['_mode']!;
        if (roles['_dynamic'] != null) _dynamicColor = roles['_dynamic'] == 'true';
      });
      ipc.close();
    } catch (_) {
      // daemon not running — local Material You still themes the app
    }
  }

  Future<void> _loadDynamicPalette() async {
    try {
      // MethodChannel to the Android wrapper (DynamicColors_MONET); returns
      // null below Android 12 or when dynamic color is unavailable.
      const dyn = MethodChannel('net.holonet.app/dynamiccolor');
      final dark = await dyn.invokeMethod<Map<dynamic, dynamic>?>('dark');
      final light = await dyn.invokeMethod<Map<dynamic, dynamic>?>('light');
      if (mounted) {
        setState(() {
          _dynamicDark = dark?.cast<String, dynamic>();
          _dynamicLight = light?.cast<String, dynamic>();
        });
      }
    } catch (_) {
      // Not Android / no Monet → seeded scheme (identical cross-platform).
    }
  }

  Brightness get _effectiveBrightness {
    switch (_themeMode) {
      case 'dark':
        return Brightness.dark;
      case 'light':
        return Brightness.light;
      default:
        return _platformBrightness;
    }
  }

  ColorScheme _buildScheme(Brightness brightness) {
    // 1. Dynamic color (Monet) when enabled + available.
    if (_dynamicColor) {
      final monet = brightness == Brightness.dark ? _dynamicDark : _dynamicLight;
      if (monet != null && monet['primary'] is int) {
        Color c(String k) => Color(monet[k] as int? ?? 0xFF6750A4);
        return ColorScheme(
          brightness: brightness,
          primary: c('primary'),
          onPrimary: c('onPrimary'),
          primaryContainer: c('primaryContainer'),
          onPrimaryContainer: c('onPrimaryContainer'),
          secondary: c('secondary'),
          onSecondary: c('onSecondary'),
          secondaryContainer: c('secondaryContainer'),
          onSecondaryContainer: c('onSecondaryContainer'),
          tertiary: c('tertiary'),
          onTertiary: c('onTertiary'),
          tertiaryContainer: c('tertiaryContainer'),
          onTertiaryContainer: c('onTertiaryContainer'),
          error: c('error'),
          onError: c('onError'),
          errorContainer: c('errorContainer'),
          onErrorContainer: c('onErrorContainer'),
          surface: c('surface'),
          onSurface: c('onSurface'),
          surfaceContainerHighest: c('surfaceContainerHighest'),
          outline: c('outline'),
          outlineVariant: c('outlineVariant'),
          inverseSurface: c('inverseSurface'),
          onInverseSurface: c('onInverseSurface'),
        );
      }
    }
    // 2. Seeded scheme from OUR engine — byte-identical with KMP + Qt.
    final seed = Argb.fromHex(_seedHex) ?? defaultSeed;
    final mode = brightness == Brightness.dark ? MaterialYouMode.dark : MaterialYouMode.light;
    final s = MaterialYouScheme.fromSeed(seed, mode);
    Color col(Argb a) => Color.fromARGB(a.a, a.r, a.g, a.b);
    return ColorScheme(
      brightness: brightness,
      primary: col(s.primary),
      onPrimary: col(s.onPrimary),
      primaryContainer: col(s.primaryContainer),
      onPrimaryContainer: col(s.onPrimaryContainer),
      secondary: col(s.secondary),
      onSecondary: col(s.onSecondary),
      secondaryContainer: col(s.secondaryContainer),
      onSecondaryContainer: col(s.onSecondaryContainer),
      tertiary: col(s.tertiary),
      onTertiary: col(s.onTertiary),
      tertiaryContainer: col(s.tertiaryContainer),
      onTertiaryContainer: col(s.onTertiaryContainer),
      error: col(s.error),
      onError: col(s.onError),
      errorContainer: col(s.errorContainer),
      onErrorContainer: col(s.onErrorContainer),
      surface: col(s.surface),
      onSurface: col(s.onSurface),
      surfaceContainerHighest: col(s.surfaceContainerHighest),
      outline: col(s.outline),
      outlineVariant: col(s.outlineVariant),
      inverseSurface: col(s.inverseSurface),
      onInverseSurface: col(s.inverseOnSurface),
    );
  }

  @override
  Widget build(BuildContext context) {
    return MaterialApp(
      title: 'HoloNet',
      debugShowCheckedModeBanner: false,
      theme: ThemeData(
        useMaterial3: true,
        colorScheme: _buildScheme(Brightness.light),
        appBarTheme: const AppBarTheme(centerTitle: false),
        cardTheme: const CardTheme(elevation: 0),
      ),
      darkTheme: ThemeData(
        useMaterial3: true,
        colorScheme: _buildScheme(Brightness.dark),
        appBarTheme: const AppBarTheme(centerTitle: false),
        cardTheme: const CardTheme(elevation: 0),
      ),
      themeMode: _themeMode == 'system'
          ? ThemeMode.system
          : (_themeMode == 'dark' ? ThemeMode.dark : ThemeMode.light),
      home: HomeScreen(
        seedHex: _seedHex,
        dynamicColor: _dynamicColor,
        themeMode: _themeMode,
        onThemeChanged: (mode, seed, dyn) async {
          setState(() {
            _themeMode = mode;
            _seedHex = seed;
            _dynamicColor = dyn;
          });
          try {
            const token = String.fromEnvironment('HOLONET_TOKEN', defaultValue: '');
            final ipc = HoloIpc();
            await ipc.connect(token);
            await ipc.request('settings.set', {
              'values': {
                'theme_mode': mode,
                'seed_color': seed,
                'dynamic_color': dyn ? 'true' : 'false',
              }
            });
            ipc.close();
          } catch (_) {}
        },
      ),
    );
  }
}

// ---------------------------------------------------------------------------
// Home (connect) with M3 expressive widgets
// ---------------------------------------------------------------------------

class HomeScreen extends StatefulWidget {
  final String seedHex;
  final bool dynamicColor;
  final String themeMode;
  final Future<void> Function(String mode, String seed, bool dyn) onThemeChanged;
  const HomeScreen({
    super.key,
    required this.seedHex,
    required this.dynamicColor,
    required this.themeMode,
    required this.onThemeChanged,
  });

  @override
  State<HomeScreen> createState() => _HomeScreenState();
}

class _HomeScreenState extends State<HomeScreen> {
  int _navIndex = 0;
  String _state = 'disconnected';
  List<Map<String, dynamic>> _profiles = [];
  String? _error;

  @override
  void initState() {
    super.initState();
    _boot();
  }

  Future<void> _boot() async {
    try {
      const token = String.fromEnvironment('HOLONET_TOKEN', defaultValue: '');
      final ipc = HoloIpc();
      await ipc.connect(token);
      ipc.events.listen((ev) {
        if (ev['name'] == 'state.changed') {
          setState(() => _state = (ev['payload'] as Map<String, dynamic>)['state'] ?? _state);
        }
      });
      await _refresh(ipc);
      _ipc = ipc;
    } catch (e) {
      setState(() => _error = 'daemon unreachable: $e');
    }
  }

  HoloIpc? _ipc;

  Future<void> _refresh(HoloIpc? ipc) async {
    ipc ??= _ipc;
    if (ipc == null) return;
    final st = await ipc.request('state.get', {});
    final res = st['result'] as Map<String, dynamic>? ?? {};
    final lst = await ipc.request('profiles.list', {});
    final profiles = ((lst['result'] as Map<String, dynamic>? ?? {})['profiles'] as List? ?? [])
        .map((e) => Map<String, dynamic>.from(e as Map))
        .toList();
    setState(() {
      _state = res['state'] ?? _state;
      _profiles = profiles;
    });
  }

  Future<void> _toggle() async {
    if (_state == 'connected') {
      await _ipc?.request('session.disconnect', {});
    } else if (_profiles.isNotEmpty) {
      await _ipc?.request('session.connect', {'profileId': _profiles.first['id']});
    } else {
      if (mounted) {
        ScaffoldMessenger.of(context).showSnackBar(
          const SnackBar(content: Text('Import or add a server first')),
        );
      }
      return;
    }
    await _refresh(null);
  }

  @override
  Widget build(BuildContext context) {
    final cs = Theme.of(context).colorScheme;
    final pages = [
      _connectPage(cs),
      _serversPage(cs),
      _settingsPage(cs),
    ];
    return Scaffold(
      body: CustomScrollView(
        slivers: [
          // M3 large top app bar (collapses on scroll).
          SliverAppBar.large(
            title: const Text('HoloNet'),
            actions: [
              IconButton(
                tooltip: 'Settings',
                icon: const Icon(Icons.settings_outlined),
                onPressed: () => setState(() => _navIndex = 2),
              ),
            ],
          ),
          SliverToBoxAdapter(
            child: Align(
              alignment: Alignment.topCenter,
              child: ConstrainedBox(
                constraints: const BoxConstraints(maxWidth: 760),
                child: Column(
                  children: [
                    if (_error != null) Padding(
                        padding: const EdgeInsets.all(24),
                        child: Card(
                          color: cs.errorContainer,
                          child: Padding(
                            padding: const EdgeInsets.all(16),
                            child: Row(children: [
                              Icon(Icons.error_outline, color: cs.onErrorContainer),
                              const SizedBox(width: 12),
                              Expanded(
                                child: Text(_error!, style: TextStyle(color: cs.onErrorContainer)),
                              ),
                            ]),
                          ),
                        ),
                      ),
                    pages[_navIndex],
                  ],
                ),
              ),
            ),
          ),
        ],
      ),
      // M3 navigation bar.
      bottomNavigationBar: NavigationBar(
        selectedIndex: _navIndex,
        onDestinationSelected: (i) => setState(() => _navIndex = i),
        destinations: const [
          NavigationDestination(icon: Icon(Icons.shield_outlined), selectedIcon: Icon(Icons.shield), label: 'Home'),
          NavigationDestination(icon: Icon(Icons.dns_outlined), selectedIcon: Icon(Icons.dns), label: 'Servers'),
          NavigationDestination(icon: Icon(Icons.settings_outlined), selectedIcon: Icon(Icons.settings), label: 'Settings'),
        ],
      ),
      // M3 FAB (extended while disconnected).
      floatingActionButton: _navIndex == 0
          ? FloatingActionButton.extended(
              onPressed: _toggle,
              icon: const Icon(Icons.power_settings_new),
              label: Text(_state == 'connected' ? 'Disconnect' : 'Connect'),
            )
          : null,
    );
  }

  Widget _connectPage(ColorScheme cs) {
    final connected = _state == 'connected';
    return Padding(
      padding: const EdgeInsets.fromLTRB(24, 8, 24, 96),
      child: Column(
        children: [
          // The connect orb — M3 shape scale (extra-large), state-tinted.
          Semantics(
            button: true,
            label: 'Toggle connection',
            child: Material(
              color: connected ? cs.primaryContainer : cs.surfaceContainerHighest,
              shape: const CircleBorder(),
              child: InkWell(
                customBorder: const CircleBorder(),
                onTap: _toggle,
                child: SizedBox(
                  width: 184,
                  height: 184,
                  child: Center(
                    child: Column(
                      mainAxisSize: MainAxisSize.min,
                      children: [
                        Icon(
                          connected ? Icons.shield : Icons.shield_outlined,
                          size: 56,
                          color: connected ? cs.onPrimaryContainer : cs.onSurfaceVariant,
                        ),
                        const SizedBox(height: 8),
                        Text(
                          _state.toUpperCase(),
                          style: Theme.of(context).textTheme.titleMedium?.copyWith(
                                color: connected ? cs.onPrimaryContainer : cs.onSurfaceVariant,
                              ),
                        ),
                      ],
                    ),
                  ),
                ),
              ),
            ),
          ),
          const SizedBox(height: 24),
          // Active profile card on the container scale.
          if (_profiles.isNotEmpty)
            Card(
              color: cs.surfaceContainerLow,
              child: ListTile(
                leading: Icon(Icons.vpn_key_outlined, color: cs.primary),
                title: Text('${_profiles.first['name']}'),
                subtitle: Text('${_profiles.first['driver']} · ${_profiles.first['source']}', maxLines: 1, overflow: TextOverflow.ellipsis),
                trailing: Icon(Icons.chevron_right, color: cs.onSurfaceVariant),
                onTap: () => setState(() => _navIndex = 1),
              ),
            ),
          const SizedBox(height: 16),
          Text(
            'Material You · ${widget.dynamicColor ? "dynamic palette" : "seeded ${widget.seedHex}"}',
            style: Theme.of(context).textTheme.labelMedium?.copyWith(color: cs.onSurfaceVariant),
          ),
        ],
      ),
    );
  }

  Widget _serversPage(ColorScheme cs) {
    return Padding(
      padding: const EdgeInsets.fromLTRB(16, 0, 16, 96),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Text('Servers', style: Theme.of(context).textTheme.headlineSmall),
          const SizedBox(height: 8),
          FilledButton.tonalIcon(
            onPressed: () async {
              // Import from clipboard.
              final data = await Clipboard.getData('text/plain');
              if (data?.text != null && data!.text!.isNotEmpty) {
                await _ipc?.request('configs.import', {'kind': 'auto', 'data': data.text});
                await _refresh(null);
              }
            },
            icon: const Icon(Icons.content_paste),
            label: const Text('Import from clipboard'),
          ),
          const SizedBox(height: 12),
          ..._profiles.map(
            (p) => Card(
              color: cs.surfaceContainerLow,
              child: ListTile(
                leading: Icon(Icons.language, color: cs.tertiary),
                title: Text('${p['name']}'),
                subtitle: Text('${p['driver']} · ${p['server']}:${p['port']}', maxLines: 1, overflow: TextOverflow.ellipsis),
                trailing: IconButton(
                  icon: const Icon(Icons.play_arrow),
                  onPressed: () async {
                    await _ipc?.request('session.connect', {'profileId': p['id']});
                    await _refresh(null);
                    setState(() => _navIndex = 0);
                  },
                ),
              ),
            ),
          ),
          if (_profiles.isEmpty)
            Padding(
              padding: const EdgeInsets.all(24),
              child: Text(
                'No servers yet — import a link (ss://, vmess://, vless://, trojan://, hysteria2://…) or ask a provider.',
                style: TextStyle(color: cs.onSurfaceVariant),
              ),
            ),
        ],
      ),
    );
  }

  // The Material You control page: theme mode, dynamic color, seed picker.
  Widget _settingsPage(ColorScheme cs) {
    return Padding(
      padding: const EdgeInsets.fromLTRB(16, 0, 16, 96),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Text('Settings', style: Theme.of(context).textTheme.headlineSmall),
          const SizedBox(height: 16),
          Text('Appearance', style: Theme.of(context).textTheme.titleLarge),
          const SizedBox(height: 4),
          Text(
            'Choose how HoloNet looks. Your seed color is shared across platforms.',
            style: Theme.of(context).textTheme.bodyMedium?.copyWith(color: cs.onSurfaceVariant),
          ),
          const SizedBox(height: 16),
          // Theme mode segmented control.
          Card(
            color: cs.surfaceContainerLow,
            child: Column(
              children: [
                RadioListTile<String>(
                  secondary: const Icon(Icons.brightness_auto),
                  title: const Text('Follow system'),
                  value: 'system',
                  groupValue: widget.themeMode,
                  onChanged: (v) => widget.onThemeChanged(v!, widget.seedHex, widget.dynamicColor),
                ),
                RadioListTile<String>(
                  secondary: const Icon(Icons.light_mode),
                  title: const Text('Light'),
                  value: 'light',
                  groupValue: widget.themeMode,
                  onChanged: (v) => widget.onThemeChanged(v!, widget.seedHex, widget.dynamicColor),
                ),
                RadioListTile<String>(
                  secondary: const Icon(Icons.dark_mode),
                  title: const Text('Dark'),
                  value: 'dark',
                  groupValue: widget.themeMode,
                  onChanged: (v) => widget.onThemeChanged(v!, widget.seedHex, widget.dynamicColor),
                ),
              ],
            ),
          ),
          const SizedBox(height: 12),
          // Dynamic color switch (Android 12+ wallpaper palette).
          Card(
            color: cs.surfaceContainerLow,
            child: SwitchListTile(
              secondary: const Icon(Icons.wallpaper),
              title: const Text('Dynamic color (wallpaper)'),
              subtitle: const Text('Android 12+; otherwise the seed applies'),
              value: widget.dynamicColor,
              onChanged: (v) => widget.onThemeChanged(widget.themeMode, widget.seedHex, v),
            ),
          ),
          const SizedBox(height: 12),
          // Seed picker: curated Material palette + custom hex.
          Card(
            color: cs.surfaceContainerLow,
            child: Padding(
              padding: const EdgeInsets.all(16),
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  Text('Seed color · 10 pastels', style: Theme.of(context).textTheme.titleMedium),
                  const SizedBox(height: 12),
                  Wrap(
                    spacing: 12,
                    runSpacing: 12,
                    children: [
                      for (final preset in _seedColorPresets)
                        _SeedSwatch(
                          name: preset.name,
                          hex: preset.hex,
                          selected: widget.seedHex.toUpperCase() == preset.hex.toUpperCase(),
                          onTap: () => widget.onThemeChanged(widget.themeMode, preset.hex, widget.dynamicColor),
                        ),
                    ],
                  ),
                  const SizedBox(height: 16),
                  Row(
                    children: [
                      Expanded(
                        child: OutlinedButton.icon(
                          onPressed: () async {
                            final hex = await showDialog<String>(
                              context: context,
                              builder: (ctx) => _CustomSeedDialog(initialHex: widget.seedHex),
                            );
                            if (hex != null && Argb.fromHex(hex) != null) {
                              await widget.onThemeChanged(widget.themeMode, hex, widget.dynamicColor);
                            }
                          },
                          icon: const Icon(Icons.edit),
                          label: const Text('Custom color'),
                        ),
                      ),
                    ],
                  ),
                ],
              ),
            ),
          ),
        ],
      ),
    );
  }
}

class _SeedSwatch extends StatelessWidget {
  final String name;
  final String hex;
  final bool selected;
  final VoidCallback onTap;
  const _SeedSwatch({required this.name, required this.hex, required this.selected, required this.onTap});

  @override
  Widget build(BuildContext context) {
    final cs = Theme.of(context).colorScheme;
    final color = Color(_parseHex(hex));
    return Semantics(
      button: true,
      selected: selected,
      label: '$name seed color, $hex',
      child: InkWell(
        onTap: onTap,
        customBorder: const CircleBorder(),
        child: Container(
          width: 48,
          height: 48,
          decoration: BoxDecoration(
            color: color,
            shape: BoxShape.circle,
            border: selected ? Border.all(color: cs.primary, width: 3) : null,
          ),
          child: selected ? Icon(Icons.check, color: _onColor(color)) : null,
        ),
      ),
    );
  }

  static int _parseHex(String h) {
    var s = h.replaceFirst('#', '');
    if (s.length == 6) s = 'FF$s';
    return int.tryParse(s, radix: 16) ?? 0xFF6750A4;
  }

  static Color _onColor(Color c) => c.computeLuminance() > 0.5 ? Colors.black : Colors.white;
}

class _SeedColorPreset {
  final String name;
  final String hex;
  const _SeedColorPreset(this.name, this.hex);
}

class _CustomSeedDialog extends StatefulWidget {
  final String initialHex;
  const _CustomSeedDialog({required this.initialHex});

  @override
  State<_CustomSeedDialog> createState() => _CustomSeedDialogState();
}

class _CustomSeedDialogState extends State<_CustomSeedDialog> {
  late final TextEditingController _controller;
  late Color _selectedColor;

  @override
  void initState() {
    super.initState();
    _controller = TextEditingController(text: widget.initialHex);
    _selectedColor = _parseColor(widget.initialHex) ?? const Color(0xFF6750A4);
  }

  @override
  void dispose() {
    _controller.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    final parsed = _parseColor(_controller.text);
    return AlertDialog(
      title: const Text('Choose a custom color'),
      content: SingleChildScrollView(
        child: Column(
          mainAxisSize: MainAxisSize.min,
          children: [
            const Text('Drag on the color wheel or enter a hex value.'),
            const SizedBox(height: 16),
            Center(
              child: _ColorWheelPicker(
                color: _selectedColor,
                onColorChanged: (color) {
                  setState(() {
                    _selectedColor = color;
                    _controller.value = TextEditingValue(
                      text: _colorToHex(color),
                      selection: TextSelection.collapsed(offset: _colorToHex(color).length),
                    );
                  });
                },
              ),
            ),
            const SizedBox(height: 16),
            TextField(
              controller: _controller,
              onChanged: (value) {
                final color = _parseColor(value);
                setState(() {
                  if (color != null) _selectedColor = color;
                });
              },
              decoration: const InputDecoration(
                labelText: 'Hex color',
                hintText: '#RRGGBB',
                border: OutlineInputBorder(),
              ),
            ),
          ],
        ),
      ),
      actions: [
        TextButton(onPressed: () => Navigator.pop(context), child: const Text('Cancel')),
        FilledButton(
          onPressed: parsed == null ? null : () => Navigator.pop(context, _controller.text.trim()),
          child: const Text('Apply'),
        ),
      ],
    );
  }

  static Color? _parseColor(String value) {
    final hex = value.trim().replaceFirst('#', '');
    if (!RegExp(r'^[0-9a-fA-F]{6}$').hasMatch(hex)) return null;
    return Color(0xFF000000 | int.parse(hex, radix: 16));
  }

  static String _colorToHex(Color color) =>
      '#${color.red.toRadixString(16).padLeft(2, '0')}'
      '${color.green.toRadixString(16).padLeft(2, '0')}'
      '${color.blue.toRadixString(16).padLeft(2, '0')}'.toUpperCase();
}

class _ColorWheelPicker extends StatelessWidget {
  final Color color;
  final ValueChanged<Color> onColorChanged;
  const _ColorWheelPicker({required this.color, required this.onColorChanged});

  static const double _diameter = 232;

  void _select(Offset point) {
    final center = const Offset(_diameter / 2, _diameter / 2);
    final radius = _diameter / 2 - 12;
    final delta = point - center;
    final hue = (math.atan2(delta.dy, delta.dx) * 180 / math.pi + 360) % 360;
    final saturation = (delta.distance / radius).clamp(0.0, 1.0).toDouble();
    onColorChanged(HSVColor.fromAHSV(1, hue, saturation, 1).toColor());
  }

  @override
  Widget build(BuildContext context) => GestureDetector(
        behavior: HitTestBehavior.opaque,
        onPanDown: (details) => _select(details.localPosition),
        onPanUpdate: (details) => _select(details.localPosition),
        child: Semantics(
          label: 'Color wheel. Drag to choose a custom seed color.',
          child: CustomPaint(
            size: const Size.square(_diameter),
            painter: _ColorWheelPainter(color),
          ),
        ),
      );
}

class _ColorWheelPainter extends CustomPainter {
  final Color color;
  const _ColorWheelPainter(this.color);

  @override
  void paint(Canvas canvas, Size size) {
    final center = Offset(size.width / 2, size.height / 2);
    final radius = size.shortestSide / 2 - 12;
    final rect = Rect.fromCircle(center: center, radius: radius);
    canvas.drawCircle(
      center,
      radius,
      Paint()
        ..shader = const SweepGradient(
          colors: [Colors.red, Colors.yellow, Colors.green, Colors.cyan, Colors.blue, Color(0xFFFF00FF), Colors.red],
        ).createShader(rect),
    );
    canvas.drawCircle(
      center,
      radius,
      Paint()
        ..shader = RadialGradient(colors: [Colors.white, Colors.transparent]).createShader(rect),
    );
    canvas.drawCircle(center, radius, Paint()..color = Colors.white.withValues(alpha: .9)..style = PaintingStyle.stroke..strokeWidth = 1);

    final hsv = HSVColor.fromColor(color);
    final angle = hsv.hue * math.pi / 180;
    final marker = center + Offset(math.cos(angle), math.sin(angle)) * (radius * hsv.saturation);
    canvas.drawCircle(marker, 10, Paint()..color = Colors.white);
    canvas.drawCircle(marker, 8, Paint()..color = color);
    canvas.drawCircle(marker, 8, Paint()..color = Colors.black54..style = PaintingStyle.stroke..strokeWidth = 1.5);
  }

  @override
  bool shouldRepaint(covariant _ColorWheelPainter oldDelegate) => oldDelegate.color != color;
}
