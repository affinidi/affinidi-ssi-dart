import 'package:http/http.dart' as http;

/// Creates the default HTTP client for fetches driven by untrusted input.
///
/// Outside `dart:io` (browsers, WebAssembly) the platform owns name
/// resolution and connections, so this is the plain platform client. URL
/// checks in `remote_fetch.dart` still apply, but nothing checks the
/// address a host name resolves to: a public-looking name that resolves to
/// a private or loopback address is not refused on these platforms.
///
/// In a browser this is a `BrowserClient`, which maps
/// `followRedirects = false` to the fetch option `redirect: 'error'`. The
/// redirect-following code in `remote_fetch.dart` therefore never sees a
/// redirect there: a redirecting URL fails with a network error instead.
/// On the web, give URLs that answer directly, or pass a client that
/// handles redirects in a way you trust.
http.Client createGuardedHttpClient() => http.Client();
