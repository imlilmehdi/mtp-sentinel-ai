import { test } from "node:test";
import assert from "node:assert/strict";
import { dailyChallenge, selfSolveText, lessonFor } from "../src/ctf-daily.ts";
import { solveCtf } from "../src/ctf.ts";
import { teachLesson, wantsTeaching } from "../src/teach.ts";

test("agent self-solves daily challenge all categories", () => {
  for (let d = 1; d <= 28; d++) {
    const c = dailyChallenge(`2027-01-${String(d).padStart(2, "0")}`);
    const hits = solveCtf(c.body);
    assert.ok(hits.some(h => h.flag === c.flag), `${c.date} ${c.category}`);
    assert.ok(lessonFor(c).length > 10);
  }
});
test("digest does not ask Mehdi to solve", () => {
  const c = dailyChallenge("2026-12-29");
  const t = selfSolveText(c, true, "Base64", 10, false);
  assert.match(t, /خودم حل کردم/); assert.match(t, /لازم نیست حلش کنی/);
  assert.doesNotMatch(t, /فلگ رو همینجا بفرست/);
});
test("teaching mode simple Persian", () => {
  assert.ok(wantsTeaching("آموزش امنیت بده"));
  assert.match(teachLesson("آموزش SQL"), /درس ساده/);
  assert.match(teachLesson("آموزش امنیت"), /موضوع رو بگو/);
});
