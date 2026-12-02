// Vulnerable JavaScript sample -- every line here SHOULD be flagged.
// (Lab fixture only. The key below is a fake value for testing.)

const apiKey = "A9f8K2mQ7xP4wR1tY6vB3nH8sD5jF2kL";
const awsKey = "AKIAIOSFODNN7EXAMPLE";
const ghToken = "ghp_abcdefghijklmnopqrstuvwxyz1234567890";

const el = document.getElementById("out");
el.innerHTML = userInput;
el.outerHTML = "<b>" + userInput + "</b>";
document.write(userInput);
document.writeln("<p>" + name + "</p>");

eval(userInput);
const fn = new Function("return " + userInput);
setTimeout("doSomething()", 100);

const crypto = require("crypto");
const hash = crypto.createHash("md5").update(data).digest("hex");
const hash2 = crypto.createHash("sha1").update(data).digest("hex");

const { exec } = require("child_process");
exec("ls " + userInput);
execSync("rm " + filename);
child_process.exec("ls " + userInput);

const res = await fetch(userUrl);
const data2 = await axios.get(userUrl);

const token = Math.random().toString(36).slice(2);
const id = Math.random() * 1000000;

process.env.NODE_ENV = "development";

const https = require("https");
const agent = new https.Agent({ rejectUnauthorized: false });

const jwt = require("jsonwebtoken");
jwt.decode(token, { verify_signature: false });

const template = `Hello ${name}`;
document.body.innerHTML = `<div>${userInput}</div>`;
