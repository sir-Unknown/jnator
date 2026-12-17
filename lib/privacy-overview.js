/** Compact field-level privacy review; suggestions never change masking rules. */
import { markableBodies } from "./value-search.js";
import { isSensitiveKey, normalizeKey } from "./security-filters.js";
import { childPath, itemPath, fieldRulesFor, ruleFor, typeMarker, valueKey } from "./sensitive-categories.js";
import { typedParamValue } from "./form-params.js";

/** A conservative key-name hint, not a verdict about the actual value. */
function suggestedCategory(key) {
  const name = normalizeKey(key);
  if (/(email|emailaddress)$/.test(name)) return "email";
  if (/(phone|phonenumber|mobile|mobilenumber|telephone|fax)$/.test(name)) return "phone";
  if (/(username|loginname)$/.test(name)) return "username";
  if (/(organization|company|business|department|team)(name)?$/.test(name)) return "organization";
  if (/(birthdate|dateofbirth|dob)$/.test(name)) return "birthdate";
  if (/(address|street|postcode|postalcode|zipcode|city|location|latitude|longitude)$/.test(name)) return "address";
  if (/^(ip|mac)$/.test(name)) return "address";
  if (name === "name" || /(firstname|lastname|middlename|givenname|familyname|displayname|fullname|surname)$/.test(name)) return "name";
  if (name === "id" || /(userid|personid|accountid|customerid|employeeid|identifier|nationalid|passportnumber|taxid|bsn)$/.test(name)) return "id";
  if (/^(title|message|body|content|comment|comments|description)$/.test(name)) return "text";
  return null;
}

/** Captured values for a grouped row, in snapshot/list order, without copying a list. */
export function* overviewValues(endpoint, field, rules) {
  // A row counts only the occurrences it was built from: values with their own exact-value mark form
  // separate rows, and a row for one exact value shows only that value.
  const fieldRules = fieldRulesFor(rules, field.where, field.endpointKey);
  const belongs = value => {
    const own = ruleFor(rules, fieldRules, field.path, field.key, value)?.scope === "value";
    return field.valueKey === undefined ? !own : own && valueKey(value) === field.valueKey;
  };
  function* atPath(value, path = "") {
    if (path === field.path) { if (belongs(value)) yield value; return; }
    if (!field.path.startsWith(path) || value === null || typeof value !== "object") return;
    if (Array.isArray(value)) {
      for (const item of value) yield* atPath(item, itemPath(path));
    } else {
      for (const [key, child] of Object.entries(value)) yield* atPath(child, childPath(path, key));
    }
  }
  for (const snapshot of endpoint.snapshots) {
    for (const { where, body } of markableBodies(snapshot)) {
      if (where === field.where) yield* atPath(body);
    }
  }
}

/**
 * One row per body kind and field path across the retained snapshots.
 * `sample` is for the category picker; actual value inspection uses overviewValues on demand.
 */
export function summarizePrivacy(endpoint, endpointKey, rules) {
  const filtered = new Map();
  const potential = new Map();
  for (const snapshot of endpoint.snapshots) {
    for (const { where, body, params = false } of markableBodies(snapshot)) {
      const fieldRules = fieldRulesFor(rules, where, endpointKey);
      function visit(value, path = "", key = "") {
        const container = value !== null && typeof value === "object";
        const rule = ruleFor(rules, fieldRules, path, key, container ? undefined : value);
        // The masked exporter replaces an unmarked secret container as a whole.
        const automatic = !rule && key && isSensitiveKey(key);
        if (container && !automatic) {
          if (Array.isArray(value)) {
            for (const item of value) visit(item, itemPath(path), key);
          } else {
            for (const [name, child] of Object.entries(value)) {
              visit(child, childPath(path, name), childPath("", name) === "*" ? "" : name);
            }
          }
          return;
        }
        if (rule?.id === "keep") return;
        const categoryId = rule?.id || (automatic ? "secret" : suggestedCategory(key));
        if (!categoryId) return;
        const source = rule ? "marked" : automatic ? "automatic" : "suggested";
        const rows = source === "suggested" ? potential : filtered;
        const exactValue = rule?.scope === "value" ? valueKey(value) : undefined;
        const id = `${where}\u0000${path}\u0000${exactValue ?? ""}`;
        const existing = rows.get(id);
        if (existing) { existing.count++; return; }
        const markerValue = params && typeof value === "string" ? typedParamValue(value) : value;
        const marker = container ? "<secret>" : typeMarker(markerValue, source === "suggested" ? undefined : categoryId);
        rows.set(id, {
          where, path, key, endpointKey, params, source, categoryId, valueKey: exactValue,
          marker, sample: container ? null : value, count: 1, editable: !container
        });
      }
      visit(body);
    }
  }
  return { filtered: [...filtered.values()], potential: [...potential.values()] };
}
