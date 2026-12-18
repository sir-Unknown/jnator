/**
 * Key-name hints: which kind of personal data a field name suggests.
 * Only a guess from the name, never a verdict about the value; nothing here
 * changes a mark. Used to suggest categories and to order the Values list.
 */
import { normalizeKey } from "./security-filters.js";

/** Category id → pattern on the normalized key (lower case, no "-" or "_"), and optionally one it must not match. First match wins. */
const KEY_HINTS = [
  ["email", /mail(?:address)?$/],
  ["phone", /(?:phone|phonenumber|mobile|mobilenumber|telephone|fax|cellphone|msisdn)$|^(?:tel|cell)$/],
  ["username", /(?:username|loginname|accountname|screenname|nickname|userhandle)$|^(?:login|handle|alias)$/],
  ["organization", /(?:organization|company|business|department|team|employer)(?:name)?$/],
  // Every part of a date of birth: birthdate, birthday, birthmonth, birthyear, dateOfBirth, yearOfBirth, dob, born, geboortedatum…
  ["birthdate", /(?:birth(?:date|day|month|year|time)?|(?:date|day|month|year)ofbirth|dob|geboorte(?:datum|dag|maand|jaar)?)$|^born(?:on|at|date)?$/,
    /(?:place|country|city|town|plaats|land)ofbirth$/],
  // "ip", "ipAddress", "clientIp", "lastIpAddress"; a word that merely ends in "ip" ("zip", "relationship") is not one
  ["ip", /^ip(?:v4|v6)?(?:address|addr)?$|ip(?:v4|v6)?(?:address|addr)$|(?:client|remote|user|source|origin|forwarded|real|public|private|local|host|server|peer|visitor|sender|login|last)ip(?:v4|v6)?$/],
  ["address", /(?:address|street|housenumber|postcode|postalcode|zipcode|city|location|latitude|longitude|(?:place|city|town|country)ofbirth|birthplace)$|^(?:mac|lat|lng|lon)$/],
  ["name", /^name$|(?:firstname|lastname|middlename|givenname|familyname|displayname|fullname|realname|surname)$|(?:person|contact|parent|guardian|child|student|pupil|teacher|author|owner|member|employee|customer|patient|sender|recipient|creator|participant)name$/],
  ["id", /^id$|(?:userid|personid|accountid|customerid|employeeid|identifier|nationalid|passportnumber|taxid|bsn|ssn)$/],
  ["text", /^(?:title|message|body|content|comment|comments|description)$/]
];

/** @returns {string|null} A category id the key name suggests, or null */
export function suggestCategory(key) {
  const name = normalizeKey(key);
  for (const [id, pattern, except] of KEY_HINTS) if (pattern.test(name) && !except?.test(name)) return id;
  return null;
}

/** Categories whose field names are certain enough to be masked without review. */
const AUTOMATIC = new Set(["name", "email", "phone", "birthdate", "ip"]);
/** Of the address hints a postal address and coordinates count: a city or a location may as well be a place or a facility. */
const AUTOMATIC_ADDRESS = /(?:address|street|housenumber|postcode|postalcode|zipcode|latitude|longitude)$|^(?:lat|lng|lon)$/;
/** Of the username hints only a name that says so: a bare "login", "handle" or "alias" is too generic. */
const AUTOMATIC_USERNAME = /(?:username|loginname|accountname|screenname|nickname|userhandle)$/;

/**
 * The category a field name makes certain enough to mask without review: a person's name ("firstName",
 * "last_name", "parentName"), a username ("username", "accountName"), an email address, a phone number, a
 * postal address or coordinates ("address", "street", "postcode", "latitude"), an IP address ("ipAddress",
 * "clientIp") or a date of birth. A bare "name" is only a suggestion, because it just as well names a
 * school or a product; so is "city" or "location". A mark of the user on the field, the exact value or the
 * field name always wins.
 * @returns {"name"|"username"|"email"|"phone"|"address"|"ip"|"birthdate"|null}
 */
export function automaticCategory(key) {
  const id = suggestCategory(key);
  const name = normalizeKey(key);
  if (id === "name") return name === "name" ? null : "name";
  if (id === "address") return AUTOMATIC_ADDRESS.test(name) ? "address" : null;
  if (id === "username") return AUTOMATIC_USERNAME.test(name) ? "username" : null;
  return AUTOMATIC.has(id) ? id : null;
}

/** Whether a field name is (a part of) a date of birth; such fields are reviewed first. */
export function isBirthKey(key) {
  return suggestCategory(key) === "birthdate";
}

/** How personal a category usually is: higher is reviewed first. */
const RANK = { email: 5, phone: 5, username: 5, birthdate: 5, name: 4, address: 4, ip: 4, id: 3, organization: 2, text: 1 };

/** @returns {number} 0 for no hint */
export function hintRank(categoryId) {
  return RANK[categoryId] || 0;
}

/** Hint from the shape of a value, for fields whose name says nothing. */
const TYPE_HINTS = { "email address": "email", UUID: "id" };

/**
 * @param {string} name - Field name ("" if none)
 * @param {string} type - Value kind from classifyValue
 * @returns {string|null}
 */
export function hintFor(name, type) {
  return (name && suggestCategory(name)) || TYPE_HINTS[type] || null;
}
