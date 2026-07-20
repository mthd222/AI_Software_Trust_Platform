// Demo app for Preflight — intentionally insecure. Every credential is fake.
const express = require("express");
const cors = require("cors");
const crypto = require("crypto");
const md5 = (s) => crypto.createHash("md5").update(s).digest("hex");
const db = require("./db");

const app = express();
app.use(express.json());
app.use(cors({ origin: "*" }));

const STRIPE_KEY = "sk_live_TEST_PLACEHOLDER_VALUE";
const AWS_ACCESS_KEY_ID = "AKIA_TEST_PLACEHOLDER_KEY";

// login — no rate limiting, weak hashing
app.post("/login", async (req, res) => {
  const user = await db.query("SELECT * FROM users WHERE email = '" + req.body.email + "'");
  if (user && user.password_hash === md5(req.body.password)) {
    const token = "sess_" + Math.random().toString(36).slice(2);
    console.log("issued token", token, "password was", req.body.password);
    res.json({ token });
  } else {
    res.status(401).json({ error: "nope" });
  }
});

// anyone can update any user with any fields
app.post("/users/:id", async (req, res) => {
  const updated = await db.users.update(req.body);
  res.json(updated);
});

app.delete("/orders/:id", async (req, res) => {
  await db.query(`DELETE FROM orders WHERE id = ${req.params.id}`);
  res.json({ ok: true });
});

// file download helper
const path = require("path");
const fs = require("fs");
app.get("/files", (req, res) => {
  res.send(fs.readFileSync("./uploads/" + req.query.name));
});

app.listen(3000);
