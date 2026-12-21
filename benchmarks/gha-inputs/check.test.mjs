import {check, CheckError} from "./check.mjs";
import assert from "node:assert/strict";
const action = "inputs: {java-version: {required: true}, distribution: {required: true, default: zulu}}";
const call = keys => "jobs: {test: {steps: [{uses: set-up@v1, with: {" + keys + "}}]}}";
const cases = [
  [call("JAVA-version: 11"), action, []],
  [call(""), action, ["missing:java-version"]],
  [call("java-version: 11, other: 2"), action, ["unknown:other"]],
  [call(""), "inputs: {force: {required: true, default: false}}", []],
  [call(""), "inputs: {force: {required: true, default: ''}}", []],
  [call("args: test, entryPoint: test"), "runs: {using: docker}", []],
  [call("args: test, entryPoint: test"), "runs: {using: node24}", ["unknown:args","unknown:entryPoint"]],
  ["jobs: {x: {uses: loop, with: {key: 2}}}", "on: workflow_call", ["unknown:key"]],
  ["jobs: {x: {uses: loop}}", "on: [workflow_call]", []],
  ["jobs: {x: {uses: loop}}", "on: {workflow_call: {inputs: {flag: {required: true, type: string}}}}", ["missing:flag"]],
  [call("abc: a"), "inputs: {abc: {required: false}}", []],
  [call("constructor: x"), "inputs: {constructor: {}}", []],
  [call("java-version: 11"), "inputs: {java-version: {required: true}}", []],
  ["jobs: {x: {steps: [{uses: a}, {uses: a}]}}", "inputs: {x: {required: true}}", ["missing:x","missing:x"]],
  ["jobs: {x: {steps: [{uses: a}, {uses: b}]}}", "inputs: {x: {required: true}}", ["missing:x"],"b"],
  ["jobs: {x: {steps: [{uses: a}, {uses: b}]}}", "inputs: {x: {required: true}}", []]
];
for(const [a,b,expect,ref] of cases) {
  const r=check(a,b,ref);
  assert.deepEqual(r.issues.map(x=>x.kind+":"+x.key),expect);
  if(r.refs.length>1&&!ref)assert.equal(r.ref,"");
}
const invalid=[
  ["",action], [call(""),""],["jobs:\n  invalid: [",action],[call("key: x, key: y"),action],
  [call("java-version: 11, JAVA-VERSION: 12"), action], [call(""), "inputs: {k: {required: yes}}"],
  [call(""), "inputs: {k: {required: 'never'}}"],[call(""), "inputs: {x: {}, X: {}}"],
  [call(""),"on: push\njobs: {}"],["jobs: {}",action],[call(""),"inputs: [k]"],
  [call(""),"invalid target"],[call(""),"x".repeat(131073)],[call(""),"on: workflow_call"],
  [call(""),"inputs: {key:}"],[call(""),"inputs: {}\n---\ninputs: {}"],
  ["jobs: {test: {steps: [{uses: a, with: [x]}]}}", action]
];
for(const [i,[a,b]] of invalid.entries())assert.throws(()=>check(a,b),CheckError,"case "+i);
console.log(cases.length+" comparisons + "+invalid.length+" unsupported cases passed");
