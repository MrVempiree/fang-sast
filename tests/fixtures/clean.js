// Clean JavaScript sample -- NOTHING here should be flagged.

const apiKey = process.env.API_KEY;
const token = process.env.AUTH_TOKEN;

const el = document.getElementById("out");
el.textContent = userInput;
const node = document.createElement("p");
node.textContent = name;
el.appendChild(node);

const parsed = JSON.parse(userInput);
const result = compute(userInput);

const crypto = require("crypto");
const hash = crypto.createHash("sha256").update(data).digest("hex");
const token2 = crypto.randomBytes(32).toString("hex");

const { execFile } = require("child_process");
execFile("ls", ["-l", dir], (err, stdout) => {});

const res = await fetch("https://api.example.com/health");
const data2 = await axios.get("https://api.example.com/users");

const id = crypto.getRandomValues(new Uint32Array(1))[0];

process.env.NODE_ENV = "production";

const https = require("https");
const agent = new https.Agent({ rejectUnauthorized: true });

const jwt = require("jsonwebtoken");
jwt.verify(token, PUBLIC_KEY, { algorithms: ["RS256"] });

const safe = escapeHtml(userInput);
el.textContent = safe;
