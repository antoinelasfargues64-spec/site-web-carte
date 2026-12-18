const http = require("http");
const fs = require("fs");
const path = require("path");
const crypto = require("crypto");
const os = require("os");

const PORT = 3000;
const DATA_FILE = path.join(__dirname, "data.json");
const INDEX_FILE = path.join(__dirname, "public", "index.html");

const sessions = new Map(); // token -> { uid, email, name }

function loadDB() {
  if (!fs.existsSync(DATA_FILE)) {
    const initial = { users: {}, cardsByUser: {} };
    fs.writeFileSync(DATA_FILE, JSON.stringify(initial, null, 2));
    return initial;
  }
  return JSON.parse(fs.readFileSync(DATA_FILE, "utf8"));
}

function saveDB(db) {
  fs.writeFileSync(DATA_FILE, JSON.stringify(db, null, 2));
}

function hashPassword(password, salt) {
  return crypto.scryptSync(password, salt, 64).toString("hex");
}

function parseBody(req) {
  return new Promise((resolve, reject) => {
    let body = "";
    req.on("data", chunk => { body += chunk.toString(); });
    req.on("end", () => {
      try { resolve(body ? JSON.parse(body) : {}); }
      catch (e) { reject(e); }
    });
  });
}

function sendJson(res, status, payload) {
  res.writeHead(status, { "Content-Type": "application/json; charset=utf-8" });
  res.end(JSON.stringify(payload));
}

function getAuthedUser(req) {
  const auth = req.headers["authorization"] || "";
  const token = auth.startsWith("Bearer ") ? auth.slice(7) : "";
  return sessions.get(token) || null;
}

function getLocalIP() {
  const nets = os.networkInterfaces();
  for (const name of Object.keys(nets)) {
    for (const net of nets[name]) {
      if (net.family === "IPv4" && !net.internal) return net.address;
    }
  }
  return "localhost";
}

const server = http.createServer(async (req, res) => {
  const urlPath = req.url.split("?")[0];

  // Servir l'interface web
  if (req.method === "GET" && (urlPath === "/" || urlPath === "/index.html")) {
    if (!fs.existsSync(INDEX_FILE)) {
      res.writeHead(404, { "Content-Type": "text/plain; charset=utf-8" });
      return res.end("Fichier public/index.html introuvable.");
    }
    res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
    return fs.createReadStream(INDEX_FILE).pipe(res);
  }

  // Inscription
  if (req.method === "POST" && urlPath === "/api/register") {
    try {
      const { email, password, name } = await parseBody(req);
      const cleanEmail = (email || "").trim().toLowerCase();
      if (!cleanEmail || !password || password.length < 6) {
        return sendJson(res, 400, { error: "E-mail valide et mot de passe (6 caractères min.) requis." });
      }
      const db = loadDB();
      if (db.users[cleanEmail]) {
        return sendJson(res, 409, { error: "Un compte existe déjà avec cet e-mail." });
      }
      const uid = "u_" + crypto.randomBytes(6).toString("hex");
      const salt = crypto.randomBytes(16).toString("hex");
      const user = {
        uid,
        email: cleanEmail,
        name: (name || "").trim() || cleanEmail.split("@")[0],
        salt,
        passwordHash: hashPassword(password, salt)
      };
      db.users[cleanEmail] = user;
      db.cardsByUser[uid] = [];
      saveDB(db);

      const token = crypto.randomBytes(24).toString("hex");
      sessions.set(token, { uid: user.uid, email: user.email, name: user.name });
      return sendJson(res, 200, { token, user: { uid: user.uid, email: user.email, name: user.name } });
    } catch {
      return sendJson(res, 400, { error: "Requête invalide." });
    }
  }

  // Connexion
  if (req.method === "POST" && urlPath === "/api/login") {
    try {
      const { email, password } = await parseBody(req);
      const cleanEmail = (email || "").trim().toLowerCase();
      const db = loadDB();
      const user = db.users[cleanEmail];
      if (!user) {
        return sendJson(res, 401, { error: "E-mail ou mot de passe incorrect." });
      }
      const candidateHash = hashPassword(password || "", user.salt);
      const a = Buffer.from(user.passwordHash, "hex");
      const b = Buffer.from(candidateHash, "hex");
      if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) {
        return sendJson(res, 401, { error: "E-mail ou mot de passe incorrect." });
      }
      const token = crypto.randomBytes(24).toString("hex");
      sessions.set(token, { uid: user.uid, email: user.email, name: user.name });
      return sendJson(res, 200, { token, user: { uid: user.uid, email: user.email, name: user.name } });
    } catch {
      return sendJson(res, 400, { error: "Requête invalide." });
    }
  }

  // Routes protégées : Cartes
  const sessionUser = getAuthedUser(req);
  if (!sessionUser) {
    return sendJson(res, 401, { error: "Non authentifié." });
  }

  if (req.method === "GET" && urlPath === "/api/cards") {
    const db = loadDB();
    const list = db.cardsByUser[sessionUser.uid] || [];
    return sendJson(res, 200, { cards: list });
  }

  if (req.method === "POST" && urlPath === "/api/cards") {
    const card = await parseBody(req);
    if (!card || !card.id) return sendJson(res, 400, { error: "Carte invalide." });
    const db = loadDB();
    const list = db.cardsByUser[sessionUser.uid] || [];
    const idx = list.findIndex(c => c.id === card.id);
    if (idx >= 0) list[idx] = card;
    else list.unshift(card);
    db.cardsByUser[sessionUser.uid] = list;
    saveDB(db);
    return sendJson(res, 200, { ok: true, card });
  }

  if (req.method === "DELETE" && urlPath.startsWith("/api/cards/")) {
    const cardId = decodeURIComponent(urlPath.replace("/api/cards/", ""));
    const db = loadDB();
    const list = db.cardsByUser[sessionUser.uid] || [];
    db.cardsByUser[sessionUser.uid] = list.filter(c => c.id !== cardId);
    saveDB(db);
    return sendJson(res, 200, { ok: true });
  }

  res.writeHead(404, { "Content-Type": "application/json; charset=utf-8" });
  res.end(JSON.stringify({ error: "Route introuvable" }));
});

server.listen(PORT, "0.0.0.0", () => {
  const ip = getLocalIP();
  console.log("==================================================");
  console.log("ScanCard Pro Local démarré !");
  console.log(`Ordinateur : http://localhost:${PORT}`);
  console.log(`Téléphone  : http://${ip}:${PORT} (même Wi-Fi)`);
  console.log("==================================================");
});
