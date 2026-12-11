import 'package:http/http.dart' as http;

/// Creates the default HTTP client for fetches driven by untrusted input.
///
/// Outside `dart:io` (browsers, WebAssembly) the platform owns name
/// resolution and connections, so this is the plain platform client. URL
/// checks in `remote_fetch.dart` still apply.
http.Client createGuardedHttpClient() => http.Client();
