/**
 * GraphQL
 *
 * A GraphQL API answers every operation on one URL, so grouping requests by method and path merges
 * unrelated operations into one schema where every field is optional. The operation is what tells
 * them apart, so each one becomes its own endpoint.
 */

const NAME = "[_A-Za-z][_0-9A-Za-z]*";
const OPERATION_NAME = new RegExp(`^${NAME}$`);
const DECLARED = new RegExp(`\\b(query|mutation|subscription)\\s+(${NAME})`);
/** A document starts with a selection set, or with an operation or fragment that opens one. */
const DOCUMENT = /^\s*(?:(?:query|mutation|subscription|fragment)\b[^{]*)?\{/;
const ROOT_FIELD = new RegExp(`\\{\\s*(?:${NAME}\\s*:\\s*)?(${NAME})`);

/**
 * The operation a GraphQL request body runs.
 * The name is, in this order: `operationName`, the name declared in the document, the first field it
 * selects (`{ pupils { id } }` is "pupils"), or "anonymous". Text that only has a `query` property, such
 * as a search request, is not GraphQL. Batches (arrays) are not split.
 * @param {string|null|undefined} bodyText - The raw request body
 * @returns {{ name: string, type: "query"|"mutation"|"subscription" } | null}
 */
export function graphqlOperation(bodyText) {
  if (typeof bodyText !== "string" || !bodyText.trimStart().startsWith("{")) return null;

  let body;
  try { body = JSON.parse(bodyText); } catch { return null; }
  if (typeof body?.query !== "string") return null;

  const document = body.query.replace(/#[^\r\n]*/g, "");
  if (!DOCUMENT.test(document)) return null;

  const requested = typeof body.operationName === "string" && OPERATION_NAME.test(body.operationName)
    ? body.operationName : null;
  const declared = requested
    ? document.match(new RegExp(`\\b(query|mutation|subscription)\\s+${requested}\\b`))
    : document.match(DECLARED);
  const keyword = declared?.[1] || document.match(/^\s*(query|mutation|subscription)\b/)?.[1] || "query";

  return {
    name: requested || declared?.[2] || document.match(ROOT_FIELD)?.[1] || "anonymous",
    type: keyword
  };
}
