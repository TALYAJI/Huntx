# Changelog

## 2.0.0 (2026-12-20)

### Added
- Retrofit routes in R8-minified builds: when R8 renames Retrofit's annotation types, the verb of each
  renamed type is recovered from Retrofit's own request parser (an `instance-of` check followed by the
  verb literal), and the annotation's path is read even if its `value` element was renamed.
- Relative routes without a recognized prefix (`/login`, `feeds/...`) are reported when the method that
  loads them also calls an HTTP client (OkHttp, HttpURLConnection, Apache HttpClient, Volley), with the
  verb inferred from that call.
- Retrofit `@Url` parameters are reported: the endpoint is marked `dynamic_route` and its evidence says
  that the route is passed at run time.
- Each filtered endpoint carries a `noise_reason`: `oauth_scope`, `vocabulary_term` (schema.org),
  `placeholder` (localhost), `web_link` (documentation, profile and store pages) or `sdk_internal`.

### Known limitations
- A renamed verb type whose string R8 moved out of its branch (for example `HEAD`) is left unmapped.
- The value of a run-time `@Url` route is not recovered; the route is only flagged `dynamic_route`.

### Fixed
- Correlation: a relative route found in the bytecode is now merged into the captured request with the
  same path, so one record holds the observed host and verb and the static class and evidence. Captured
  requests are also linked to the class that loads the matching relative constant.
- URL parsing: when a complete `https://user:pass@host` URL reaches the URL parser (for example from
  imported traffic), the host is now correct and the endpoint is flagged `embedded_credentials`.
  Known limitation: the APK string extractor still splits such URLs at the colon, so in a static scan
  the host of a URL with embedded credentials is still misparsed.
- The prefixed-identifier rule rewrote ordinary words (`change-password`, `domain_blocks`) and merged
  different routes; the identifier part must now contain a digit.

## 1.1.0

### Security
- Fixed script injection in the HTML report from strings inside an analysed app.
- ADB commands are quoted for both the local and the device shell.
- CSV formula injection, oversized ZIP members and XML entities are blocked.
- Traffic redaction now covers URLs and bodies, not only headers.
- Postman exports no longer aim relative routes at an unrelated host.

### Known limitations
- A renamed verb type whose string R8 moved out of its branch (for example `HEAD`) is left unmapped.
- The value of a run-time `@Url` route is not recovered; the route is only flagged `dynamic_route`.

### Fixed
- Signer fingerprints were hashes of the signature file; they are now real X.509 fingerprints.
- Dangerous permissions, networking libraries, secrets and cleartext state were always empty or zero.
- Component names were missing from CSV and the attack surface tree.
- Class paths such as `android/support/v4/...` were reported as API endpoints.
- Endpoints were attributed to any class mentioning the same host.
- Filenames containing dots crashed `scan`; rescans mixed in old copies and stale APKs.
- Resuming a session from the menu opened an empty fake session.
- A second traffic import erased the first; invalid input produced a made-up report.
- Passport and mapping endpoint ids could disagree.

- Bounty drafts now cover cleartext, user CAs, backup and debug signing, and no longer call a cloud URL a credential.
- Email hosts, Java packages and `R.string.*` references are no longer reported as domains.

### Added
- Retrofit annotation extraction from DEX, `resources.arsc` parsing, v2/v3 signing blocks.
- `apks`, `search`, `report`, `notes --add`, `--version`, OpenAPI export, menu operation 21.
- CI for Linux, macOS and Windows.

### Changed
- License is MIT. Python 3.10 or newer is required.
- `androguard`, `jinja2` and `networkx` were unused and are no longer required.
- `python huntx.py` is replaced by `huntx` or `python -m huntx`; the script shadowed the package and broke builds.
- Removed the unreachable `huntx.dashboard` and `huntx.storage.models` modules.
