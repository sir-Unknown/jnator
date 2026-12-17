/**
 * Import Originals
 *
 * Turns an earlier "Save Original Responses" file back into HAR-like entries
 * that go through the normal capture pipeline, so the requests appear in the
 * panel again, ready for review and marking. Masked files hold no real values,
 * so those are refused with a pointer; marks files are recognised so the panel
 * can import them as marks.
 */

export const ORIGINALS_GENERATOR = "Jnator original requests and responses";
const MASKED_GENERATOR = "Jnator masked examples";
const MARKS_GENERATOR = "Jnator sensitive fields";
const MAX_EXAMPLES = 20000;

/** @returns {"originals"|"marks"|"other"} What a parsed file is, by the generator Jnator writes into it */
export function importKind(doc) {
  if (!doc || typeof doc !== "object" || Array.isArray(doc)) return "other";
  if (doc.generator === MARKS_GENERATOR) return "marks";
  if (doc.generator === ORIGINALS_GENERATOR) return "originals";
  return "other";
}

/** @returns {string|null} Why the document cannot be imported as originals, or null when it can */
export function importProblem(doc) {
  if (!doc || typeof doc !== "object" || Array.isArray(doc)) return "This is not a Jnator export";
  if (doc.generator === MASKED_GENERATOR) return "This is a masked export without real values. Import the *.original.json file instead";
  if (doc.generator !== ORIGINALS_GENERATOR) return "Not a Jnator export: choose a *.original.json or a marks file";
  if (!Array.isArray(doc.examples)) return "The export holds no requests";
  if (doc.examples.length > MAX_EXAMPLES) return `Too many requests in this export (more than ${MAX_EXAMPLES})`;
  return null;
}

/** Form text of structured params, expanding `{ url, query }` values back to "url?query". */
function formText(params) {
  const search = new URLSearchParams();
  for (const [name, value] of Object.entries(params || {})) {
    for (const item of [].concat(value)) {
      search.append(name, item !== null && typeof item === "object" ? urlText(item) : String(item));
    }
  }
  return search.toString();
}

function urlText({ url, query }) {
  const text = formText(query);
  return text ? `${url}?${text}` : url;
}

/** The request body text an example was parsed from, or null. */
function requestText(example) {
  if (example.requestBody !== undefined) return JSON.stringify(example.requestBody);
  if (example.requestForm !== undefined) return formText(example.requestForm);
  if (typeof example.requestText === "string") return example.requestText;
  return null;
}

/** The response body text: pages keep their text, JSON is written out again. */
function responseText(example) {
  const body = example.responseBody;
  if (body === null || body === undefined) return null;
  return "responseContentType" in example && typeof body === "string" ? body : JSON.stringify(body);
}

/**
 * @param {object} doc - A parsed original export that passed `importProblem`
 * @returns {{ entries: object[], skipped: number }}
 *   HAR-like entries, oldest first as exported; `skipped` counts unusable examples
 */
export function harEntriesFromOriginals(doc) {
  const entries = [];
  let skipped = 0;

  for (const example of doc.examples) {
    let url;
    try { url = new URL(example?.url); } catch { skipped++; continue; }
    if (typeof example.method !== "string" || !Number.isInteger(example.status)) {
      skipped++;
      continue;
    }

    const body = requestText(example);
    const content = responseText(example);
    const capturedAt = Number.isNaN(Date.parse(example.capturedAt)) ? new Date().toISOString() : example.capturedAt;
    entries.push({
      startedDateTime: capturedAt,
      request: {
        url: url.href === example.url || url.href === `${example.url}/` ? example.url : url.href,
        method: example.method,
        headers: Array.isArray(example.requestHeaders) ? example.requestHeaders : [],
        queryString: [...url.searchParams].map(([name, value]) => ({ name, value })),
        postData: body === null ? undefined : { text: body }
      },
      response: {
        status: example.status,
        headers: Array.isArray(example.responseHeaders) ? example.responseHeaders : [],
        content: { size: content?.length || 0 }
      },
      getContent(callback) { callback(content); }
    });
  }
  return { entries, skipped };
}
