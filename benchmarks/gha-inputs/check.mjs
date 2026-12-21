// SPDX-License-Identifier: MIT
// Only names and source locations are returned to the UI, never input values.
import { parseAllDocuments, LineCounter, isMap } from "yaml";

const limit = 131072;
export class CheckError extends Error {}
function fail(reason) { throw new CheckError(reason); }

function read(text, label) {
  if (!text.trim()) fail("Paste the " + label + " YAML to start.");
  if (text.length > limit) fail("Reduce the " + label + " to 131,072 characters or fewer.");
  const lines = new LineCounter();
  const documents = parseAllDocuments(text, { lineCounter: lines, logLevel: "silent", prettyErrors: false });
  if (documents.length !== 1) fail("Provide exactly one YAML document for the " + label + ".");
  const [doc] = documents;
  const error = doc.errors[0] || doc.warnings[0];
  if (error) {
    const at = lines.linePos(error.pos[0]);
    const why = error.code === "DUPLICATE_KEY" ? "Repeated key" : "Unsupported or invalid YAML";
    fail(why + " in the " + label + " on line " + at.line + ". Check indentation and key names.");
  }
  let data;
  try { data = doc.toJS({ mapAsMap: true, maxAliasCount: 32 }); }
  catch { fail("Simplify aliases and nesting in the " + label + "."); }
  if (!(data instanceof Map)) fail("The " + label + " must contain a YAML mapping.");
  function line(path, key) {
    const node = doc.getIn(path, true);
    const pos = isMap(node) && node.items.find(p => p.key?.value === key)?.key?.range?.[0];
    return typeof pos === "number" ? lines.linePos(pos).line : null;
  }
  return { data, line };
}

function names(map, label) {
  if (!(map instanceof Map)) fail(label + " must be a mapping of input names.");
  for (const key of map.keys()) {
    if (typeof key !== "string" || !key.trim() || key === "<<" || key.includes("${{"))
      fail(label + " needs plain input names. Expand merges and expressions first.");
  }
  return map;
}

function decl(target) {
  const y = target.data, trigger = y.get("on");
  const workflow = trigger === "workflow_call" || (Array.isArray(trigger) && trigger.includes("workflow_call"))
    || (trigger instanceof Map && trigger.has("workflow_call"));
  if (!workflow && (y.has("jobs") || y.has("on") || (!y.has("inputs") && !y.has("runs"))))
    fail("Paste an action.yml or a workflow with on.workflow_call in the target editor.");
  const spec = !workflow ? y : trigger instanceof Map ? trigger.get("workflow_call") ?? new Map() : new Map();
  if (!(spec instanceof Map)) fail("on.workflow_call must be a mapping or empty.");
  const path = workflow ? ["on", "workflow_call", "inputs"] : ["inputs"];
  const inputs = names(spec.get("inputs") ?? new Map(), "Target inputs");
  const required = new Set();
  for (const [key, def] of inputs) {
    if (!(def instanceof Map)) fail("Each input needs an attribute mapping. Use {} for an empty definition.");
    const flag = def.get("required");
    if (def.has("required") && !/^(true|false)$/i.test(String(flag))) fail("Use true or false for required.");
    if (String(flag).toLowerCase() === "true" && !def.has("default")) required.add(key);
  }
  return { workflow, inputs, required, path };
}

function findCalls(source, workflow) {
  const jobs = source.data.get("jobs");
  if (!(jobs instanceof Map)) fail("Add a jobs mapping to the caller workflow.");
  const groups = new Map();
  for (const [id, job] of jobs) {
    if (!(job instanceof Map)) fail("Each caller job needs a mapping.");
    const calls = workflow ? [job] : job.get("steps") ?? [];
    if (!Array.isArray(calls)) fail("Job steps must be a YAML sequence.");
    calls.forEach((obj, i) => {
      if (!(obj instanceof Map) || !obj.has("uses")) return;
      const ref = obj.get("uses");
      if (typeof ref !== "string" || !ref.trim() || ref.includes("${{")) fail("Use a literal uses reference.");
      const path = workflow ? ["jobs", id] : ["jobs", id, "steps", i];
      if (!groups.has(ref)) groups.set(ref, []);
      groups.get(ref).push({ obj, path, label: String(id) + (workflow ? "" : " · step " + (i + 1)) });
    });
  }
  if (!groups.size) fail(workflow ? "The target is a reusable workflow. Add a job-level uses call in the caller."
    : "The target is an action. Add a step with uses in the caller.");
  return groups;
}

export function check(callerText, targetText, selection = "") {
  const source = read(callerText, "caller"), target = read(targetText, "target");
  const { workflow, inputs, required, path } = decl(target);
  const normalize = name => workflow ? name : name.toLowerCase();
  const known = new Set([...inputs.keys()].map(normalize));
  if (known.size !== inputs.size) fail("Action input names differ only by case. Resolve duplicate names first.");
  const runs = target.data.get("runs");
  if (!workflow && runs instanceof Map && String(runs.get("using")).toLowerCase() === "docker") {
    known.add("entrypoint");
    known.add("args");
  }
  const groups = findCalls(source, workflow);
  const refs = Array.from(groups.keys());
  const ref = groups.has(selection) ? selection : refs.length === 1 ? refs[0] : "";
  const issues = [], calls = groups.get(ref) || [];
  for (const call of calls) {
    const sent = names(call.obj.get("with") ?? new Map(), "Caller with");
    const supplied = new Set([...sent.keys()].map(normalize));
    if (supplied.size !== sent.size) fail("The same action input appears twice with different capitalization.");
    const location = source.line(call.path, "uses");
    for (const key of sent.keys()) {
      if (!known.has(normalize(key))) issues.push({ kind: "unknown", key, label: call.label, side: "caller",
        line: source.line([...call.path, "with"], key) || location });
    }
    for (const key of required) {
      if (!supplied.has(normalize(key))) issues.push({ kind: "missing", key, label: call.label,
        side: "target", line: target.line(path, key) });
    }
  }
  return { workflow, refs, ref, count: calls.length, issues, declared: inputs.size };
}
