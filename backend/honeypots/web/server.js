const { createApp } = require("./app");

const app = createApp();
const server = app.listen(8080, "0.0.0.0");
server.requestTimeout = 10000;
server.headersTimeout = 5000;
