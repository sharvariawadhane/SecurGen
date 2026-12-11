const assert = require("node:assert/strict");
const test = require("node:test");
const { createApp } = require("../app");

test("renders a browser-facing decoy portal and HTML login failure", async (t) => {
  const server = createApp("SIM-AUTH-BYPASS").listen(0, "127.0.0.1");
  await new Promise((resolve) => server.once("listening", resolve));
  t.after(() => new Promise((resolve, reject) => {
    server.close((error) => error ? reject(error) : resolve());
  }));

  const address = server.address();
  const page = await fetch(`http://127.0.0.1:${address.port}/`);
  assert.equal(page.status, 200);
  assert.match(page.headers.get("content-type"), /text\/html/);
  const html = await page.text();
  assert.match(html, /<title>Admin Console<\/title>/);
  assert.match(html, /<form action="\/login" method="post">/);

  const login = await fetch(`http://127.0.0.1:${address.port}/login`, {
    method: "POST",
    body: "username=visitor&password=not-stored",
  });
  assert.equal(login.status, 401);
  assert.match(login.headers.get("content-type"), /text\/html/);
  assert.match(await login.text(), /Authentication failed/);
});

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
  assert.match(response.headers.get("content-type"), /text\/html/);
  assert.match(await response.text(), /Authentication failed/);

  const missing = await fetch(`http://127.0.0.1:${address.port}/not-a-decoy`);
  assert.equal(missing.status, 404);
  const oversized = await fetch(`http://127.0.0.1:${address.port}/login`, {
    method: "POST",
    body: "x".repeat(16 * 1024 + 1),
  });
  assert.equal(oversized.status, 413);
  assert.equal(output.length, 3);
  assert.equal(JSON.parse(output[0]).path, "/login?password=%5BREDACTED%5D");
  assert.equal(output.join("\n").includes("not-stored"), false);
  assert.equal(JSON.parse(output[2]).statusCode, 413);
});

test("enforces a global request limit", async (t) => {
  const server = createApp("SIM-AUTH-BYPASS").listen(0, "127.0.0.1");
  await new Promise((resolve) => server.once("listening", resolve));
  t.after(() => new Promise((resolve, reject) => {
    server.close((error) => error ? reject(error) : resolve());
  }));

  const address = server.address();
  const originalLog = console.log;
  console.log = () => {};
  t.after(() => {
    console.log = originalLog;
  });

  let finalResponse;
  for (let request = 0; request < 121; request += 1) {
    finalResponse = await fetch(`http://127.0.0.1:${address.port}/`);
  }

  assert.equal(finalResponse.status, 429);
  assert.ok(Number(finalResponse.headers.get("retry-after")) > 0);
});
