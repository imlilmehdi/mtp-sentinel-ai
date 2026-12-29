import { test } from "node:test";
import assert from "node:assert/strict";
import { quotaCheck, quotaRecord, DAILY_CAPS } from "../src/quota.ts";
import { addLearning, listLearning, skillsText } from "../src/learning.ts";
import { toolRegistry } from "../src/execution/runner-interface.ts";
import { signJobToken, verifyJobToken } from "../src/security/job-token.ts";
import { COMMANDS } from "../src/telegram/commands.ts";

function fakeEnv() {
  const m = new Map<string,string>();
  return { CACHE: { get: async (k:string)=>m.get(k)??null, put: async(k:string,v:string)=>{m.set(k,v);} } } as any;
}
test("quota caps enforced", async () => {
  const env = fakeEnv();
  for (let i=0;i<DAILY_CAPS["passive-scan"];i++) await quotaRecord(env,"passive-scan");
  assert.equal((await quotaCheck(env,"passive-scan")).ok, false);
});
test("learning record stored", async () => {
  const env = fakeEnv();
  await addLearning(env,{challengeId:"x",category:"کریپتو",hypothesis:"h",toolsUsed:["ctf-solver"],output:"o",verified:true,lesson:"l",confidence:.9,benchmark:"+10"});
  assert.equal((await listLearning(env)).length,1);
  assert.match(await skillsText(env), /مهارت/);
});
test("registry environments honest", () => {
  const tools = toolRegistry({});
  assert.equal(tools.find(t=>t.name==="passive-web-scan")?.available,true);
  assert.equal(tools.find(t=>t.name==="semgrep")?.environment,"github-actions");
  assert.equal(tools.find(t=>t.name==="semgrep")?.available,false);
  assert.equal(tools.find(t=>t.name==="nmap")?.available,false);
});
test("job token sign verify expiry job bind", async () => {
  const tok = await signJobToken("s3cret","JOB1",60);
  assert.equal(await verifyJobToken("s3cret",tok,"JOB1"),true);
  assert.equal(await verifyJobToken("s3cret",tok,"JOB2"),false);
  assert.equal(await verifyJobToken("wrong",tok,"JOB1"),false);
});
test("spec commands present", () => {
  const names = COMMANDS.map(c=>c[0]);
  for (const c of ["start","help","status","scan","code","apk","report","ctf","training","skills","benchmark","projects"]) assert.ok(names.includes(c),c);
});
