// The fleet schema set from disk (schema/fleet/), installed into the core's loader when this module loads.

import { bodyValidator, fleetSchema, reasonNames, useSchemas } from "./core/schemas.mjs";
// (static JSON imports, not reads beside this file: a compiled single binary has no schema directory)
import fleetSchemaJson from "../../schema/fleet/fleet.schema.json" with { type: "json" };
import reasonsJson from "../../schema/fleet/reasons.json" with { type: "json" };

const FILES = { "fleet.schema.json": fleetSchemaJson, "reasons.json": reasonsJson };
const load = (f) => { if (!Object.hasOwn(FILES, f)) throw new Error(`no bundled schema ${f}`); return JSON.parse(JSON.stringify(FILES[f])); };
useSchemas(load);

export const FLEET_SCHEMA = fleetSchema();
export const REASONS = reasonNames();
/** Each registered reason's HTTP status (a host-local code has none: undefined). */
export const REASON_STATUS = new Map(load("reasons.json").reasons.map((r) => [r.name, r.status]));
export { bodyValidator };
