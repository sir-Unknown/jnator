# Jnator

<p align="center">
  <img src="docs/jnator.png" alt="Jnator" width="1024">
</p>

**Discover. Inspect. Replay. Export. 100% local.**

Jnator is a local-first DevTools extension for analyzing browser API traffic. It captures requests, helps inspect payloads and responses, lets you edit and resend requests in page context, and can export observed behavior as OpenAPI 3.1.

There is no backend, no cloud sync, and no external dependency chain. Everything runs locally inside the browser.

## What It Does

- Captures API requests and responses from the active DevTools session
- Normalizes dynamic path segments into OpenAPI path parameters, including ids joined by underscores such as `/chats/18395_469526`
- Infers JSON Schemas from request and response bodies, and the fields of form-urlencoded request bodies
- Describes a page or a download, which has no schema, by its media type (`text/html`, `application/pdf`)
- Lists each GraphQL operation as its own endpoint
- Detects common authentication schemes such as Bearer, Basic, and API keys
- Groups endpoints by server and method inside a DevTools panel
- Lets you inspect captured traffic in detail
- Exports a generated OpenAPI 3.1 JSON document without observed values
- Exports masked examples of requests and responses for tests

## Current Feature Set

- Passive network capture from `chrome.devtools.network`
- Endpoint grouping by server
- Method and text filtering; the search text also narrows the all-endpoints view
- Public domains and requests (fonts, CDNs, analytics, support widgets, CORS preflights, static files) are hidden by default; any domain can be hidden or shown from the **Domains** list
- Color flags for endpoint triage
- One detail view in the right pane with **Overview**, **Values**, **Dates**, **Headers**, **Payload**, **Response** and **Schema** tabs
- **◎ All endpoints · overview** at the top of the endpoint list: a privacy review across everything captured, with **Overview**, **Values** and **Dates** tabs
- **Overview** is a compact privacy review: endpoint summary, marked/automatically filtered fields, and potentially sensitive keys with category actions; values are hidden until explicitly revealed, without full body or schema dumps
- Response body search
- Copy button for request/response bodies and schemas
- Resizable, collapsible endpoint list: drag the divider (or focus it and use ←/→), click its button or double-click it to collapse
- Request log per endpoint
- Selective export (API description and masked examples)
- Edit and resend from the inspected page context

## Exports For Models And Tests

**↓ Export** shows its scope above the file formats. Normally it exports **all non-hidden endpoints**: opening one endpoint or typing in search does not limit the file to what is on screen. For a subset, use **☐ Select endpoints** and tick the endpoints you want. The same three formats now export only that selection (`jnator-selected-…`); with none ticked they are disabled. **Save Marks** is session-wide in either mode.

**Save API Description (OpenAPI)** writes `jnator-<date>.openapi.json`, a structure-only OpenAPI 3.1 document you can feed to a model generator (for example `datamodel-codegen --input-file-type openapi`):

- no `example` values for parameters or body fields
- nullable fields as `type: ["string", "null"]`; `required` lists the keys present in every sample, so optional fields stand out
- array items merged over up to 50 items per response
- `enum` for non-personal codes only: UPPER_SNAKE_CASE strings, and short code-like strings or whole numbers up to 9999 under keys ending in `type`, `status`, `state`, `kind`, `category` and similar. Long values containing digits (16+ characters) are never enums, so a random OAuth `state` or token stays out
- objects keyed by ids, dates or names become maps (`additionalProperties`), so those keys stay out of the document

**Save Masked Responses** writes `jnator-<date>.masked.json`: per endpoint and status code, the latest captured request and response with the real structure and every value replaced by its type marker. Use them as test fixtures or to share what the API returns without sharing data.

```json
{
  "generator": "Jnator masked examples",
  "servers": ["https://api.example.com"],
  "examples": [
    {
      "method": "GET",
      "path": "/api/users/{userId}",
      "url": "https://api.example.com/api/users/<int>",
      "status": 200,
      "query": { "limit": "<int>" },
      "responseBody": {
        "id": "<int>",
        "displayName": "<str:10:name>",
        "email": "<str:17>",
        "avatar": null,
        "active": "<bool>",
        "roles": [{ "type": 3, "organization": { "id": "<int>", "name": "<str:12>" } }]
      }
    }
  ]
}
```

| Value | Marker |
| --- | --- |
| text of N characters | `<str:N>` |
| UUID (`8-4-4-4-12` hex digits) | `<uuid>`, or `<uuid#1>` when linked |
| e-mail address (RFC 5322) | `<email>` |
| date, date and time (RFC 3339 / ISO 8601) | `<date>`, `<datetime>` |
| IPv4, IPv6 address (RFC 791 / RFC 4291) | `<ipv4>`, `<ipv6>` |
| JSON Web Token (RFC 7519) | `<jwt>` |
| Base64, Base64url (RFC 4648) | `<base64:N>`, `<base64url:N>` |
| integer | `<int>`, except a code (below) |
| decimal number | `<float>` |
| boolean | `<bool>` |
| `null`, `""` | unchanged, like Home Assistant's redaction |
| sensitive key (`password`, `token`, …) | `<secret>` |

**Standard formats.** Text in a standard notation gets a marker that names the format instead of its length, so fixtures keep the shape: `jan@sample.example` becomes `<email>`, `2026-05-01T10:15:30Z` becomes `<datetime>`, `192.168.1.1` becomes `<ipv4>`. The formats reveal nothing about the value; the length of an e-mail address, date or address is dropped. Detection is strict on notation and a guess from shape alone: `mailto:` links, `256.1.1.1`, `2026-13-01` and a JWT without its signature part stay `<str:N>`. Base64 needs at least 16 characters, correct padding rules and either `=` padding or a mix of digits, lower and upper case (Base64url: 20 characters, a `-` or `_`, and the same mix), so plain words and hex hashes are not taken for it. It carries its length, as free text does. A category that only repeats the format is left out (`<email>` for an Email address mark), any other follows it (`<email:name>`, `<date:birthdate>`), and a link number comes first (`<ipv4#3:address>`). JWTs under fields such as `token` are still `<secret>`.

**Codes stay readable.** A small whole number (up to 9999, negative too) under a key that ends in `type`, `status`, `state`, `kind`, `category`, `visibility`, `level`, `priority`, `role`, `method`, `language`, `locale` or `currency` is a code from a fixed set, not data about a person: `roleType: 3` stays `3`, as does `status: 2` or `listType: 0`. That is what a model or a test needs to know which codes exist, and the API description lists the same codes. Larger numbers (a timestamp under `level`), decimals, text, and every other number are still masked, as are values of keys you marked: a mark on the key or the field wins, and **Not sensitive** keeps any value. In query strings and forms the same applies when the text is exactly that whole number. Text codes such as `"ADMIN"` stay masked in examples; mark the key **Not sensitive** to keep them.

**Linking equal ids.** Identifiers get a number after the type, per distinct value within one masked file: `<uuid#1>`, `<int#2>`, `<str:8#3>`. The same id therefore shows as the same marker wherever it occurs (response bodies, request bodies, forms, query strings, the example `url` and URLs inside values), so records can be mapped to each other without revealing the id. Linked are UUIDs (any case), values of identifier fields (`id`, `userId`, `user_id`, `userID`, `uuid`, `guid`; not words that merely end in "id", such as `valid`), values marked with the **Identifier** category, and dynamic id or UUID path segments. `5` and `"5"` are the same id; a category follows the number (`<int#2:id>`). Everything else, such as ages, counts and names, stays unlinked. Numbers are handed out in file order, are only valid within that file, and cannot be turned back into the id. Linking shows which values are equal (and how often ids repeat), so switch **Link equal ids** off in **↓ Export** if even that is too much.

The original value is gone; for text only the length remains. Dynamic path segments in `url` get markers too. Object keys that are data (ids, dates, names) are replaced by markers. By default, JSON arrays are cut to their first 3 items.

For long, repetitive responses, open **↓ Export → Masked response options** and enable **Compact repeated structures**. Every JSON array in request and response bodies is scanned, including nested arrays, and keeps the first example of each distinct structure: its keys and JSON types. Different or missing fields, `null`, integers versus decimals, and different nested structures remain separate variants. Different values, text lengths, object key order and repeated list items do not create extra variants.

This is structural sampling, not value deduplication: even values marked **keep** (for example different status codes inside objects) are sampled rather than all retained. The export records `arrayMode: "unique-structures"` and warns that value variations, repetitions and counts are not preserved. With the option off, `arrayMode` is `"first-3-items"`.

The option is session-only. It does not change the live response, OpenAPI, query/form parameters, or any original export. Originals always keep the full requests and responses, unredacted.

Query strings (`query`) and form-encoded request bodies (`requestForm`) are structured params. A param that holds a URL with its own query string, like the `ReturnUrl` of an OAuth login page, is expanded:

```json
{
  "method": "GET",
  "path": "/Account/Login",
  "url": "https://login.example.com/Account/Login",
  "status": 200,
  "query": {
    "ReturnUrl": {
      "url": "/connect/authorize/callback",
      "query": { "client_id": "<str:23>", "redirect_uri": "<str:39>", "response_type": "<str:4>", "scope": "<str:19>", "state": "<str:32>", "code_challenge": "<str:43>" }
    }
  },
  "responseContentType": "text/html; charset=utf-8",
  "responseBody": "<str:5120>"
}
```

Pages (HTML) keep their content type, the body becomes `<str:N>`. A redirect records its target as `redirect: { url, query }`, so an authorization `code` in a callback URL becomes `<str:N>`. Mark `client_id`, `scope` and similar as **Not sensitive** to keep them.

**Saving and importing marks.** **Save Marks** in **↓ Export** downloads your marks as `jnator-sensitive-fields-<date>.json`: field marks, name marks and your own categories. It holds no values, and exact-value and URL-part marks stay out because they are real data (the panel says so). **↑ Import** in the toolbar recognises such a file and adds its marks and categories, replacing marks for the same field and keeping everything else; **Import marks** in the details does the same. The file holds endpoint paths, field names and categories, so you can keep it with your project and import it at the start of a later session.

**Importing an earlier export.** **↑ Import** in the toolbar adds the requests of a `*.original.json` file (**Save Original Responses**) back to the panel, through the same pipeline as live capture: endpoints, schemas, the Overview, the Values tab and marking all work again, and you can export again from it, for example after adding marks. The file holds one request per endpoint and status code, so request counts and older samples of a long session are not restored; JSON bodies are written back from their parsed form, so formatting and key order of the text can differ, but the values and structure are identical. Importing adds to what is already captured and skips requests that are already present (same time, method and URL), so importing the same file twice is harmless. Masked exports and OpenAPI files hold no real values and cannot be imported (the panel says so); a marks file is imported as marks. Original files hold real data, headers and credentials included: the imported data is kept in memory like live captures and nothing is saved.

**Save Original Responses** writes the requests and responses exactly as captured to `jnator-<date>.original.json`, for your own reference. It holds the same entries in the same order as the masked file (entry *i* belongs to example *i*): URL, query params, request headers and body, status, response headers, redirect target, capture time and response body. Nothing is redacted, so the file also holds passwords, tokens and cookies from the traffic. Keep it on your machine and do not share or commit it.

### Marking Sensitive Fields

**Security tokens vs. public protocol parameters.** Anti-forgery tokens (`__RequestVerificationToken`, `antiForgeryToken`, `csrfmiddlewaretoken`, `authenticity_token`, plus `csrf`/`xsrf` names) are treated as secrets: `<secret>` in masked examples and listed as automatically filtered in Overview. A `RequestVerificationToken` header is masked like other credential headers. OAuth PKCE `code_challenge` is a public protocol parameter (a hash of the secret `code_verifier` for method `S256`), so it is not an automatic secret and is masked only like any other value (`<str:43>`). `code_verifier` is a secret. `code_challenge_method`, `response_type`, `client_id`, `scope` and `state` are not secrets either; mark them **Not sensitive** if you want them kept. If an app uses the `plain` method, the challenge equals the verifier: mark `code_challenge` as Secret / token.

**Some kinds of data are masked automatically, by field name.** No mark is needed for:

| Kind of data | Field names (any case, `-`/`_` ignored) |
|---|---|
| **Person name** | `firstName`, `lastName`, `middleName`, `givenName`, `familyName`, `surname`, `fullName`, `displayName`, and `parentName`, `ownerName`, `studentName`, … |
| **Username** | `username`, `userName`, `loginName`, `accountName`, `screenName`, `nickname`, … (not a bare `login`, `handle` or `alias`) |
| **Email address** | `email`, `mail`, `workEmail`, `emailAddress`, … |
| **Phone number** | `phone`, `phoneNumber`, `mobile`, `telephone`, `fax`, `tel`, … |
| **Address / location** | `address`, `street`, `houseNumber`, `postcode`, `postalCode`, `zipCode`, `latitude`, `longitude`, `lat`, `lng`, `lon`, … |
| **IP address** | `ip`, `ipAddress`, `ipv4`, `clientIp`, `remoteIp`, `lastIpAddress`, … (a word that merely ends in "ip", such as `zip` or `relationship`, does not count) |
| **Date of birth** | `birthDate`, `birthday`, `birthMonth`, `birthYear`, `dateOfBirth`, `dob`, `geboortedatum`, … |

Such a field is hidden behind `••••••••` in every view (click to show), is `<str:10:name>` or `<date:birthdate>` in masked exports, and has `x-sensitive` in the API description. Booleans are left alone (`isMobile: true`), and an object under such a name is not masked as a whole: its own fields decide. The name has to be certain, so these stay suggestions: a bare `name`, `city`, `location`, a place of birth, a bare `login` and anything else. The automatic mark is listed as *automatic* under **Marked & automatically filtered**, never saved to a marks file, and every decision of yours wins over it: a mark on the field, the exact value or the field name with another category, or **Not sensitive** to show the values and keep them in exports. **Not sensitive** is the **✕** on a Values group or a Dates row (*Stop masking automatically*), or the last button in the picker.

**Overview** groups observed fields by body kind and field path across retained samples, so repeated list items do not fill the screen. **Marked & automatically filtered** lists your sensitive marks and the fields that are masked without a mark: secrets by name (`password`, `token`, …) and **the kinds of data above by field name**. **Potentially sensitive keys** suggests fields from other generic key names (such as email, phone, a bare `name`, address or identifiers); it does not inspect their values or apply those marks automatically. **Mark…** opens the normal category picker, including your own categories. **Edit…** changes an existing mark. **View** opens Payload or Response for a secret object that is masked as a whole. Fields explicitly marked **keep** are not suggested again.

The **Value** column starts with an example marker. Use its eye button to reveal the captured value for checking, and click again to hide it. For grouped fields, **← / →** browse all occurrences in retained snapshot/list order, with a counter such as **2 / 20**. This also works for automatically filtered secret objects. Raw values are loaded only when requested, not collected into a second list; hiding removes the displayed text. Changing tabs/endpoints, rebuilding the view or clearing captured data hides values again. Revealing does not change marks or exports.

URL-like key names (`url`, `uri`, `link`, `href`, including suffixes) are not suggested as sensitive by themselves. Deliberate URL marks remain valid, and sensitive query fields such as `token` or `email` inside a URL are still reviewed separately.

Suggestions are hints, not a privacy guarantee. Unmarked values still receive type markers in masked exports, while original exports remain unredacted. Full headers, parameters, bodies and schemas are in their dedicated tabs. The request log remains available as a collapsible section on Overview.

Click a value in the endpoint details (request body, query parameters or responses) to give it a category. The category is appended to the marker, so you can see what the value was: `<str:10:name>`, `<int:id>`. When an endpoint returned several status codes, each status has its own response body and schema.

| Category | Example marker |
| --- | --- |
| Person name | `<str:10:name>` |
| Username | `<str:8:username>` |
| Email address | `<str:17:email>` |
| Phone number | `<str:11:phone>` |
| Address / location | `<str:14:address>` |
| Date of birth | `<date:birthdate>` for a date, else `<str:10:birthdate>` |
| Date / time | `<datetime>` or `<date>` |
| Identifier | `<int:id>` |
| Organization | `<str:12:organization>` |
| Free text (title, message) | `<str:240:text>` |
| URL / file link | `<str:48:url>` |
| Secret / token | `<secret>` |
| Not sensitive (keep value) | the real value |

A mark applies to that field path in that endpoint's response, request body or query (`values[].author.displayName`, `ReturnUrl.query.client_id`), or, with **Every "…" field on all endpoints**, to every field with that exact, case-sensitive name in requests, responses and query strings. For example, `person.Name` and `organization.Name` both match `Name`, but `name` and `displayName` do not. A specific field mark takes precedence over a global name rule. Form-encoded request bodies and query strings are shown and marked as params. Use **Not sensitive** for codes a test needs, such as a `type` or `status`. The picker shows the marker for each category and the marker without a mark. The OpenAPI export adds `x-sensitive: "<category>"` to marked fields.

**Colours and choosing a category.** Every category has its own colour, the same everywhere: the badge next to a marked value, the chips in the Overview, the Values tab, the marks list and the choice lists. The colour follows the category, so it stays the same after an import and in every session; **Not sensitive** is a quiet grey and **Secret / token** is red. Wherever you choose a category (the value picker, the Values tab rows, group headers and bulk bar, the all-endpoints field-name rows and the search-and-mark dialog) it is the same list with a coloured dot per category and **＋ Add category…** at the end: a category you add is chosen right away. In the Values tab, the all-endpoints overview and the search dialog the choice is a button that shows the current category as a chip and opens that list; click it again, click elsewhere or press Esc to close it. In the all-endpoints field-name rows your ticks and choices are kept when the view refreshes while captures arrive.

**Custom categories.** Choose **Add category…** in the value picker, enter a name (1–80 characters), then **Add & mark**. In the search-results dialog, **Add category…** adds your name to the dropdown without changing your selected rows; choose **Mark selected** to apply it. Names are generic and not tied to any application. **Organization** covers organizations of any kind.

Custom categories work like built-ins: they conceal values, appear in markers (for example `<str:9:custom-financial-data>`), and annotate schemas with `x-sensitive`. The label appears on the field badge. A name already present in the list is reused. Categories exist only in the current session, not browser storage. **Export marks** includes their definitions; **Import marks** restores definitions and assignments, including category-only files. Older marks files still work. If an imported custom id already means something else, its incoming assignments are remapped to a separate category rather than changing existing marks.

**Exact values and URL parts.** In the value picker, **This exact value everywhere** marks that one value, whatever field, endpoint or body it appears in: response and request bodies, form fields, query strings, and endpoint paths and servers in masked examples. The match is the whole value, case-sensitive: marking `Jan Jansen` does not touch `Jan Jansen wrote…`, and `123` and `"123"` count as the same value. Text, numbers and strings up to 500 characters can be marked; empty values, `true`/`false`, `null` and objects cannot. The picker shows how many captured values match. Precedence is: the field itself, then the exact value, then the field name, so an exact value can carry another category than a name rule (for example one `Name` field holding both people and organizations). A value marked **Not sensitive** never unmasks a field that is a secret by name (`password`, `token`, …).

A URL such as `https://host/avatars/<id>/photo.png?size=64&token=…` is shown in the panel as clickable parts: click the host, a path segment, a parameter name or a parameter value to mark exactly that part (the picker opens on it); click anywhere else in the URL to mark the whole value. Each query or fragment parameter has its own line, so `&` lists read as a list; copying still gives the original JSON string. Parts you marked show as `••••••••` inside the URL, behind one eye for the whole URL. The picker also lists all parts (user name, password, host, port, path segments, parameter names and values, and the address of `mailto:`/`tel:` links), so a part can be chosen there too. A part mark applies to that exact text wherever it appears as a URL part or as a whole value; parts are compared percent-decoded and case-sensitive.

In **masked examples**, a URL with `scheme://` keeps its structure by default (export option **Keep URL structure**): the host, static path segments and parameter names stay readable, as in the examples' own `url` fields, while ids, parameter values, user info and fragments are masked, for example `https://cdn.example.test/files/<uuid>/photo.png?size=<int>&token=<secret>#<str:3>`. Marks apply to every part, and parts you kept stay readable. Hosts and static paths are therefore visible unless you mark them; switch the option off to turn each URL into a single `<str:N>`. Paths and other URI forms (`/a/b`, `mailto:`) stay a single `<str:N>`, unless a part of them is marked: then every other part is masked by type.

Exact values and URL parts are real data, so they are session-only and are **not** written by **Export marks** and not read by **Import marks**; the exporter says so. They are listed under **Sensitive fields** with the value hidden behind an eye. OpenAPI contains no observed values, with two details: inferred `enum` codes that match a marked value are dropped, and `servers` keep the real hosts, because a spec needs working URLs.

**Hidden in the panel.** A marked sensitive value is immediately concealed as `••••••••`. Click the stars to show it; the eye button shows or hides it as well, and is the way to hide it again. Once shown, a click on the value opens the category choice as usual. In a URL with some parts hidden, a click on a hidden part shows the URL, while a click on a visible part marks that part. Masked header values and the rows of the Values tab show on a click in the same way. **Not sensitive (keep value)** stays visible. Changing tabs or rebuilding the view hides revealed values again. This applies to JSON/form bodies, query values, request-log bodies and marked search results. A URL containing a marked query value is concealed as a whole; the Payload tab still lets you reveal each query value individually. Header credentials in the request log have the same reveal controls as the Headers tab.

In the Schema tab, inferred enum values are omitted for sensitive fields; their type and `x-sensitive` category remain. Local searches highlight only currently displayed text and do not expose hidden values. **Copy** copies displayed JSON: hidden values become a quoted `••••••••` placeholder, revealed values are copied as shown, and eye buttons are excluded. Global value search still finds the captured values in memory, but marked results start concealed. Marking, revealing or hiding never changes the captured traffic or exports: **Save Original Responses** and the explicit **Edit & Resend** editor still use the real data. This is visual concealment, not removal from memory or protection against inspecting the panel's DOM.

**Values tab.** Each captured value appears once, with its type, occurrence count and locations. The summary shows how many matching values still need review and how many are marked. **Only unmarked** hides completed rows without losing that count. **Hide values** conceals the list; marked values start concealed and automatic secrets are counted but never listed.

- **One value:** choose **Mark as…** in its row to mark that exact value everywhere.
- **One field name:** choose **Mark all “accountName” as…** in its group header to cover every field with that name, including future captures. Click the group name to fold or expand its rows without changing any selection or mark.
- **Several values:** tick rows or whole groups. The selection bar then offers a category, **Mark selected everywhere** and **Clear selection**. Group selection and marking include matching values on other pages.
- **List options:** group by field name (default), type or not at all; order groups A–Z or **Likely sensitive first**; or **Split URLs into parts** to review hosts, path segments and query values separately.

Only the rows scroll. A page holds up to 500 values still to review and up to 1000 values in total. Marking a value makes room for the next one. **Previous** and **Next** reach the rest; a group spanning pages is labelled *continued*.

**Likely sensitive first.** With **Order** set to **Likely sensitive first**, the groups whose field name looks personal come first, and each such group says what it looks like (for example *looks like Email address*) until you mark it. The order comes from the field name only (keywords such as `email`, `phone`, `username`, `accountName`, `birthDate`, `address`, `firstName`, `displayName`, `userId`), falling back to the shape of the values for names that say nothing (an email-shaped value looks like an email address, a UUID like an identifier). Contact data, usernames and dates of birth come first, then names and addresses, then identifiers, organizations and free text; names that suggest nothing follow alphabetically. Without grouping the same order applies to the rows, and when grouping by type each type group is ranked by its strongest value. The ranking is applied before the values are split over pages, so personal-looking values are on the first page. Keys that are secrets by name (`password`, `token` and similar) are never listed, as before. This is a guess from names, not a verdict: apart from the kinds that are masked automatically (see above), nothing is marked until you do it. Hints name built-in categories only. The Overview's suggestions use the same keywords.

**Dates tab.** Like **Values**, it follows the selection on the left. Choose one endpoint to inspect its data; **‹ All endpoints** returns to the combined list on the same tab. Each date field appears once with examples, formats and occurrence counts. Birth-related names (`birthDate`, `birthMonth`, `dob`, `geboortedatum`, etc.) come first, even for values such as `birthMonth: 5`, and already count as **Sensitive** (*Date of birth*) without a decision. Other date fields follow A–Z.

Choose **Sensitive**, **Not sensitive**, or a specific category. This decision applies to the **field name across all endpoints**, not just the list you are looking at. It appears under **All marks** and travels in **Export marks**. An exact-value or field-path mark still takes precedence.

Two shortcuts act on the fields that are still undecided in the current list (so a filter narrows them): **Mark … birth-related as Date of birth** and **Mark … other undecided as Not sensitive**. Birth-related fields already count as decided (*Sensitive*) from the start, so the first one only has something to do after you have cleared such a decision. In a masked export, **Not sensitive** keeps the real date, a sensitive field gets a marker with its kind (`<date:birthdate>`), and an undecided date stays a plain type marker (`<date>`), so a field you have not looked at is never exported as it is. Examples of a sensitive field are hidden; **Hide values** hides them all. Dates in secret fields and in data keys are not listed, and a field whose values are null is not seen. Epoch timestamps (`1700000000`) are only listed under a date-of-birth name.

**Public traffic and hidden domains.** Fonts, CDNs, analytics, support widgets and CORS preflights carry nothing of you, and only add noise to the lists, the reviews and the exports. **Hide public domains and requests** (on by default; the switch is under **Domains** in **All endpoints · overview**) leaves them out everywhere: the endpoint list, the counters, **Overview**, **Values**, **Dates**, value search and every export. Two things count as public: a **domain** from a fixed list of well-known public infrastructure (for example `fonts.googleapis.com`, `use.typekit.net`, `*.gstatic.com`, `*.zdassets.com`, `*.zendesk.com`, `*.sentry.io`, `challenges.cloudflare.com`; looked up by what it is, so look-alikes such as `gstatic.com.evil.example` do not match), and a **request** that asks for nothing private: a CORS preflight (`OPTIONS`), or a `GET`/`HEAD` of a static file, icon, manifest or well-known document without credentials (no `Authorization` or API key header, and no signature or expiry in the URL). An endpoint is hidden as a request only when every request seen for it is public, so one real call keeps it visible. Your own domains, pages (HTML) and a school or other personal site are never called public; hide those yourself.

The **Domains** list shows every domain, hidden ones too, with its requests, endpoints, kind (*fonts and CDNs*, *analytics and monitoring*, *support and chat widgets*, *security checks*), why it is hidden (*Hidden by you*, *Hidden (public domain)*, *Hidden (public requests)*, or *n of m endpoints hidden*) and a **Hide**/**Show** button. **Show** also overrides the switch for that one domain. The ✕ on a domain in the endpoint list does the same as **Hide**. Hidden domains are listed in the bar under the toolbar, with a **public traffic** entry that opens the list; click a domain there to show it again. Hiding something removes its endpoints from a selection you made for export, and when the selected endpoint is hidden the view returns to **All endpoints**. Marks still apply to everything captured, hidden or not. The settings last for the session.

**Search in the all-endpoints view.** Use the toolbar search across **Overview**, **Values** and **Dates**. Overview matches domains, endpoints, field names and marks; Values matches value text, field name and location; Dates matches field names and examples. **Clear search** resets the search on all three tabs. With one endpoint open, toolbar search narrows the left list; Values and Dates have local filters for that endpoint view.

**All endpoints overview.** Start with **Field names to review**. Tick suggestions and choose **Mark selected everywhere** only if the category should apply to every occurrence of that exact name. Below the suggestions, expand **Domains** to change export visibility, **Endpoints with findings** to inspect one endpoint, or **All marks** to manage existing decisions. Automatically filtered keys are listed separately when present. Counts stay visible while the sections are closed. On an individual endpoint the same order applies: suggestions first, marked and automatically filtered fields underneath. An open section stays open when traffic or a mark refreshes that overview.

The panel follows the light or dark appearance selected in DevTools, including theme changes while it is open. Category dots and endpoint flags keep their meaning in either appearance.

**Mark by searching.** Type a value in the search bar, for example an email address. Besides URLs and paths, the search looks in the captured response bodies, request bodies and query params, and lists every endpoint with a matching value. A bar below the search shows how many fields match; **Mark as sensitive…** opens a list of those fields with their value, where you pick the kind of data (preselected when all matches are, say, email addresses), untick fields you want to leave alone, and mark the rest at once. Searching needs at least 3 characters.

Marks are listed under **Sensitive fields** in the endpoint details, including exact-value marks. They stay until DevTools closes (**Clear** keeps them) and are never saved by Jnator. To reuse them, **↓ Export marks** downloads all marks as `jnator-sensitive-fields-<date>.json`; **↑ Import marks** adds the marks from such a file, replacing marks for the same field. The file holds endpoint paths, field names and categories, no values.

## Screenshots

### Overview

![Jnator overview](docs/screenshots/overview.png)

### Schema Inference

![Jnator inferred schema and response view](docs/screenshots/schema-inference.png)

### Edit And Resend

![Jnator edit and resend](docs/screenshots/edit-resend.png)

### Selective Export

![Jnator selective export mode](docs/screenshots/selective-export.png)

## Installation

1. Clone or download this repository.
2. Open `chrome://extensions/`.
3. Enable **Developer mode**.
4. Click **Load unpacked**.
5. Select the repository folder for `Jnator`.
6. Open DevTools on any site.
7. Open the **Jnator** tab inside DevTools.

## Usage

1. Open a target site and keep DevTools open (Press F12).
2. Switch to the **Jnator** tab.
3. Browse the site normally.
4. Review captured endpoints in the left panel.
5. Inspect an endpoint to view headers, payload, response, and inferred schema.
6. Use the **↓ Export** menu to save the API description (OpenAPI), masked responses or original responses of all visible endpoints, or of the endpoints you pick with **☐ Select endpoints**.

### When Jnator Captures

- **Only while DevTools is open.** There is no background capture: capture runs in the panel through `chrome.devtools.network.onRequestFinished`, which only fires while DevTools is open.
- **After you open the Jnator tab once.** Chrome loads the panel the first time you select it. From then on it keeps capturing while you use other DevTools tabs (Elements, Network, Console), as long as DevTools stays open.
- **Only the inspected browser tab.** Other tabs are not captured.
- **API calls, pages and redirects.** JSON and other API responses, page navigations (including login pages and form posts) and redirects are captured. Scripts, styles, images, fonts and HTML fragments are skipped.
- **Earlier requests from the Network panel.** When the panel loads, Jnator imports the requests DevTools already recorded since it was opened (`chrome.devtools.network.getHAR()`). Requests made before DevTools opened are missing: open DevTools first, then reload the page or sign in.
- **Lost when DevTools closes.** Captured endpoints and responses live in memory only; export before you close DevTools.
- **Nothing is saved.** Jnator has no storage permission and keeps no state between sessions: search text, filters, hidden domains, the public-traffic switch, color flags and sensitive field marks start fresh each time DevTools opens. Only files you download leave the panel.

## Architecture

```text
Browser Tab
    |
    v
chrome.devtools.network.onRequestFinished
    |
    v
Security Filters      lib/security-filters.js
Path Normalizer       lib/normalizer.js
Schema Inference      lib/schema-inference.js
OpenAPI Generator     lib/openapi-generator.js
Masked Examples       lib/masked-examples.js
Sensitive Categories  lib/sensitive-categories.js
DevTools Panel UI     panel.html + panel.js
```

## Security And Privacy Model

Jnator is local-first, but it is not a data-loss-prevention product. The extension reduces risk during export, yet the live UI can still display sensitive traffic that already exists in the browser network stream.

### What Jnator Captures

- Request URL, method, status code, and response headers
- Query parameter names and sample values
- Request bodies when present in captured traffic
- Response bodies when available through DevTools `getContent()`
- Authentication scheme type when it can be inferred

**GraphQL.** A GraphQL API answers every operation on one URL, so grouping by method and path would merge unrelated operations into one schema where every field is optional. A JSON `POST` whose `query` is a GraphQL document therefore becomes one endpoint per operation, written as `/graphql#GetPupils` (the part after `#` only keeps the paths apart). The name is the `operationName`, else the name declared in the document, else the first field it selects, else `anonymous`. The operation shows in the API description as `x-graphql-operation` with its type, and its `operationId` ends in its name. Batches (a JSON array of operations) and operations sent in a URL are not split. A request that merely has a `query` property, such as a search box, is not GraphQL.

**Requests without an answer.** A request that was blocked, cancelled or failed (status 0) is not captured: it has no response to describe, and `0` is not a status code OpenAPI accepts.

**Pusher.** `stats.pusher.com` is Pusher's own telemetry and counts as public traffic. The auth endpoint and channels of the app that uses Pusher do not.

### What Appears In The UI

- The panel can show raw request and response payloads for inspection
- Headers from the latest request are in a collapsible **Headers** section. Sensitive request and response headers are masked by default, with a reveal toggle
- Captured snapshots are kept in memory in the DevTools panel state during the session

Important: because the UI is an inspection surface, sensitive values may still be visible there if the underlying traffic contains them. Treat the panel as sensitive debugging output.

### What Goes Into The Export

- OpenAPI paths, methods, parameter names and types, and inferred schemas
- Observed response status codes
- Detected security scheme metadata
- Masked examples: bodies with type markers, as described in [Exports For Models And Tests](#exports-for-models-and-tests)

Headers are never exported. The OpenAPI export holds no observed values except the kept codes. What does come from real traffic: hostnames, static path segments (a slug like `/organizations/example-corp` stays), field names and the kept codes.

### Replay Model

The **Edit & Resend** feature runs `fetch()` in the inspected page context via `chrome.devtools.inspectedWindow.eval`.

That means:

- replay uses the page session and can include the page's cookies through `credentials: "include"`
- replay behavior is subject to the page context, browser security rules, and target server behavior
- replay is intended for debugging captured requests, not for secure secret handling

### Practical Limits

- Sensitive field and safe code detection are rule-based, not perfect classification
- Non-JSON payloads are only partially understood
- The tool observes what DevTools exposes; it does not bypass browser security boundaries
- You should review generated specs before sharing them outside your machine

## Customization

You can tune filtering and redaction in `lib/security-filters.js`.

- `EXCLUDED_PATTERNS`: ignore analytics, assets, or internal domains
- `SENSITIVE_BODY_KEYS`: fields whose type is not inferred and whose value is `<secret>` in masked examples
- `SAFE_ENUM_KEY_SUFFIXES`: keys whose short codes are kept as `enum` in the OpenAPI export

Categories and the marker format are defined in `lib/sensitive-categories.js`.

## Technical Notes

- Manifest V3
- Chrome DevTools extension
- Minimum Chrome version: 110
- No permissions: nothing is stored or sent anywhere
- Zero npm dependencies
- Pure HTML, CSS, and JavaScript

## Development

The library code in `lib/` has tests for the privacy guarantees of the exports. They need Node.js 22 or newer and no packages:

```sh
node --test
```

The same tests run on every push and pull request (`.github/workflows/test.yml`).

## Project Status

Jnator is usable today as an open source developer tool and is currently optimized for local exploration, debugging, and OpenAPI bootstrapping from observed browser traffic.

## Scope And Support

- Built for personal use and shared publicly because it may be useful to others.
- This project is shared as-is.
- Issues and PRs are welcome, but active support is not guaranteed.
- The tool is optimized for my workflow and may not fit every use case.

## Contact

If you'd like to connect professionally, you can find me on LinkedIn:

- https://www.linkedin.com/in/professor-jader-santos/

## License

MIT
