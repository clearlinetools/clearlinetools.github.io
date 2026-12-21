import { readFileSync as read } from "node:fs";
import { join } from "node:path";
import { deepEqual, equal } from "node:assert/strict";
import { check } from "./check.mjs";
const [data] = process.argv.slice(2);
if (!data) throw new Error("Pass a directory verified by replay.py");
const tables = ".";
const rows = file => {
  const [head, ...items] = read(join(tables, file + ".tsv"), "utf8").trimEnd().split("\n");
  return items.map(x => Object.fromEntries(x.split("\t").map((v,i)=>[head.split("\t")[i],v])));
};
const sources = rows("sources");
const cases = rows("results").concat(rows("additional"));
const findings = [];
for (const row of cases) {
  const key = row.case, hits = {};
  for (const side of ["old","new"]) {
    const get = type => {
      const s=sources.find(x=>x.case===key && x.path.startsWith(side+"/"+type+"/"));
      return read(join(data,key,s.path),"utf8");
    };
    const caller=get("caller"), target=get("remote");
    const ref=row.target+"@"+row[side+"_ref"];
    try {
      const test = check(caller, target, ref);
      equal(test.ref, ref);
      hits[side]=[...new Set(test.issues.map(i=>i.kind+":"+i.key))].sort();
    } catch (err) {
      console.error(key, side, err.message.slice(0, 90));
      process.exitCode = 1;
    }
  }
  if(!hits.old || !hits.new)continue;
  const labels=["missing","unknown"].flatMap(k=>row[k]==="-"?[]:row[k].split(",").map(s=>k+":"+s)).sort();
  deepEqual(hits.old,[],key);
  deepEqual(hits.new, labels,key);
  findings.push([key,hits.new.length]);
}
console.log("pairs",findings.length, "T findings",findings.filter(([k])=>k.startsWith("T")).reduce((n,[,x])=>n+x,0),
 "T issues",findings.filter(([k,n])=>k.startsWith("T")&&n).length,"H issues",findings.filter(([k,n])=>k.startsWith("H")&&n).length);
