const assert = require("node:assert/strict");
const test = require("node:test");
const { createApp } = require("../app");

test("serves controlled decoys and redacts sensitive query values in event logs", async (t) => {
  const app = createApp("SIM-AUTH-BYPASS");
  const server = app.listen(0, "127.0.0.1");
  await new Promise((resolve) => server.once("listening", resolve));
  t.after(() => new Promise((resolve, reject) => {
    server.close((error) => error ? reject(error) : resolve());
  }));

  const address = server.address();
  const output = [];
  const originalLog = console.log;
  console.log = (line) => output.push(line);
  t.after(() => {
    console.log = originalLog;
  });

  const response = await fetch(`http://127.0.0.1:${address.port}/login?password=secret`, {
    method: "POST",
    body: "username=visitor&password=not-stored",
  });
  assert.equal(response.status, 401);
  assert.deepEqual(await response.json(), { message: "Invalid username or password" });

  const missing = await fetch(`http://127.0.0.1:${address.port}/not-a-decoy`);
  assert.equal(missing.status, 404);
  assert.equal(output.length, 2);
  assert.equal(JSON.parse(output[0]).path, "/login?password=%5BREDACTED%5D");
  assert.equal(output.join("\n").includes("not-stored"), false);
});
