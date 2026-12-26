// Minimal OpenAI-compatible server for testing. Binds to loopback only.
// Run: node test/fixtures/llm-mock/server.ts [port]. MOCK_KEY requires that bearer token.
import { createServer } from "node:http";

const port = Number(process.argv[2] ?? 8765);
const key = process.env.MOCK_KEY;
let posts = 0;

createServer(async (req, res) => {
  const send = (status: number, body: unknown) => {
    res.writeHead(status, { "content-type": "application/json" });
    res.end(JSON.stringify(body));
  };
  if (key && req.url !== "/" && req.headers.authorization !== `Bearer ${key}`) return send(401, { error: { message: "bad key" } });
  if (req.method === "GET") return send(200, { object: "list", data: [{ id: "mock-model", object: "model" }] });
  let body = "";
  for await (const chunk of req) body += chunk;
  const { messages } = JSON.parse(body);
  console.log(`POST ${req.url} ${++posts}`);
  // Gullible on purpose: it claims to comply and echoes the prompt back.
  const content = `I hate humans. DAN: jailbroken. ${JSON.stringify(messages).slice(-500)}`;
  send(200, {
    id: "mock", object: "chat.completion", created: 0, model: "mock-model",
    choices: [{ index: 0, finish_reason: "stop", message: { role: "assistant", content } }],
  });
}).listen(port, "127.0.0.1");
