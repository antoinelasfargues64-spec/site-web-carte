const http = require("http");
const fs = require("fs");
const path = require("path");
const crypto = require("crypto");
const os = require("os");

const DEFAULT_PORT = Number(process.env.PORT) || 3000;
const DATA_FILE = path.join(__dirname, "data.json");
const INDEX_FILE = path.join(__dirname, "public", "index.html");

const sessions = new Map(); // token -> { uid, email, name }

function ensureInitialDB() {
  const initial = { users: {}, cardsByUser: {} };
  fs.writeFileSync(DATA_FILE, JSON.stringify(initial, null, 2), "utf8");
  return initial;
}

function loadDB() {
  try {
    if (!fs.existsSync(DATA_FILE)) {
      return ensureInitialDB();
    }
    const raw = fs.readFileSync(DATA_FILE, "utf8").trim();
    if (!raw) {
      return ensureInitialDB();
    }
    const parsed = JSON.parse(raw);
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
      throw new Error("Structure JSON invalide");
    }
    if (!parsed.users || typeof parsed.users !== "object") parsed.users = {};
    if (!parsed.cardsByUser || typeof parsed.cardsByUser !== "object") parsed.cardsByUser = {};
    return parsed;
  } catch (err) {
    console.warn("Réparation automatique de data.json :", err.message);
    try {
      if (fs.existsSync(DATA_FILE)) {
        fs.copyFileSync(DATA_FILE, `${DATA_FILE}.bak-${Date.now()}`);
      }
    } catch {}
    return ensureInitialDB();
  }
}

function saveDB(db) {
  const tmpFile = `${DATA_FILE}.tmp`;
  fs.writeFileSync(tmpFile, JSON.stringify(db, null, 2), "utf8");
  fs.renameSync(tmpFile, DATA_FILE);
}

function hashPassword(password, salt) {
  return crypto.scryptSync(String(password), salt, 64).toString("hex");
}

function verifyPassword(password, salt, expectedHex) {
  const candidateHex = hashPassword(password, salt);
  const a = Buffer.from(expectedHex, "hex");
  const b = Buffer.from(candidateHex, "hex");
  if (a.length === 0 || a.length !== b.length) return false;
  return crypto.timingSafeEqual(a, b);
}

function parseBody(req) {
  return new Promise((resolve, reject) => {
    let body = "";
    req.on("data", chunk => {
      body += chunk.toString("utf8");
      if (body.length > 25 * 1024 * 1024) {
        reject(new Error("Données trop volumineuses."));
        req.destroy();
      }
    });
    req.on("end", () => {
      if (!body.trim()) return resolve({});
      try {
        resolve(JSON.parse(body));
      } catch {
        reject(new Error("Format JSON invalide dans la requête."));
      }
    });
    req.on("error", err => reject(err));
  });
}

function sendJson(res, status, payload) {
  if (res.headersSent) return;
  res.writeHead(status, {
    "Content-Type": "application/json; charset=utf-8",
    "Cache-Control": "no-store",
    "Access-Control-Allow-Origin": "*",
    "Access-Control-Allow-Headers": "Content-Type, Authorization",
    "Access-Control-Allow-Methods": "GET, POST, DELETE, OPTIONS"
  });
  res.end(JSON.stringify(payload));
}

function getAuthedUser(req) {
  const auth = req.headers["authorization"] || "";
  const token = auth.startsWith("Bearer ") ? auth.slice(7).trim() : "";
  if (!token) return null;
  return sessions.get(token) || null;
}

function getLocalIPs() {
  const ips = [];
  const nets = os.networkInterfaces();
  for (const name of Object.keys(nets)) {
    for (const net of nets[name] || []) {
      if (net.family === "IPv4" && !net.internal && !ips.includes(net.address)) {
        ips.push(net.address);
      }
    }
  }
  return ips;
}

function handleRequest(req, res) {
  (async () => {
    const urlPath = (req.url || "/").split("?")[0];

    if (req.method === "OPTIONS") {
      res.writeHead(204, {
        "Access-Control-Allow-Origin": "*",
        "Access-Control-Allow-Headers": "Content-Type, Authorization",
        "Access-Control-Allow-Methods": "GET, POST, DELETE, OPTIONS"
      });
      return res.end();
    }

    // Page d'accueil
    if (req.method === "GET" && (urlPath === "/" || urlPath === "/index.html")) {
      if (!fs.existsSync(INDEX_FILE)) {
        res.writeHead(404, { "Content-Type": "text/plain; charset=utf-8" });
        return res.end("Fichier public/index.html introuvable.");
      }
      res.writeHead(200, {
        "Content-Type": "text/html; charset=utf-8",
        "Cache-Control": "no-store"
      });
      return fs.createReadStream(INDEX_FILE).pipe(res);
    }

    // Test santé serveur
    if (req.method === "GET" && urlPath === "/api/health") {
      return sendJson(res, 200, { ok: true, mode: "local" });
    }

    // Inscription
    if (req.method === "POST" && urlPath === "/api/register") {
      try {
        const body = await parseBody(req);
        const cleanEmail = String(body.email || "").trim().toLowerCase();
        const password = String(body.password || "");
        const name = String(body.name || "").trim();

        if (!cleanEmail || !cleanEmail.includes("@")) {
          return sendJson(res, 400, { error: "Veuillez saisir une adresse e-mail valide." });
        }
        if (password.length < 6) {
          return sendJson(res, 400, { error: "Le mot de passe doit contenir au moins 6 caractères." });
        }

        const db = loadDB();
        if (db.users[cleanEmail]) {
          return sendJson(res, 409, { error: "Un compte existe déjà avec cet e-mail. Connectez-vous." });
        }

        const uid = "u_" + crypto.randomBytes(6).toString("hex");
        const salt = crypto.randomBytes(16).toString("hex");
        const user = {
          uid,
          email: cleanEmail,
          name: name || cleanEmail.split("@")[0],
          salt,
          passwordHash: hashPassword(password, salt)
        };

        db.users[cleanEmail] = user;
        if (!Array.isArray(db.cardsByUser[uid])) {
          db.cardsByUser[uid] = [];
        }
        saveDB(db);

        const token = crypto.randomBytes(24).toString("hex");
        const sessionUser = { uid: user.uid, email: user.email, name: user.name };
        sessions.set(token, sessionUser);

        return sendJson(res, 200, { token, user: sessionUser });
      } catch (err) {
        return sendJson(res, 400, { error: err.message || "Requête d'inscription invalide." });
      }
    }

    // Connexion
    if (req.method === "POST" && urlPath === "/api/login") {
      try {
        const body = await parseBody(req);
        const cleanEmail = String(body.email || "").trim().toLowerCase();
        const password = String(body.password || "");

        if (!cleanEmail || !password) {
          return sendJson(res, 400, { error: "Veuillez saisir votre e-mail et votre mot de passe." });
        }

        const db = loadDB();
        const user = db.users[cleanEmail];
        if (!user || !user.salt || !user.passwordHash) {
          return sendJson(res, 401, { error: "E-mail ou mot de passe incorrect." });
        }

        if (!verifyPassword(password, user.salt, user.passwordHash)) {
          return sendJson(res, 401, { error: "E-mail ou mot de passe incorrect." });
        }

        const token = crypto.randomBytes(24).toString("hex");
        const sessionUser = { uid: user.uid, email: user.email, name: user.name };
        sessions.set(token, sessionUser);

        return sendJson(res, 200, { token, user: sessionUser });
      } catch (err) {
        return sendJson(res, 400, { error: err.message || "Requête de connexion invalide." });
      }
    }

    // Routes protégées
    const sessionUser = getAuthedUser(req);
    if (!sessionUser) {
      return sendJson(res, 401, { error: "Session expirée ou non authentifiée. Veuillez vous reconnecter." });
    }

    if (req.method === "GET" && urlPath === "/api/me") {
      return sendJson(res, 200, { user: sessionUser });
    }

    if (req.method === "DELETE" && urlPath === "/api/account") {
      try {
        const db = loadDB();
        const emailKey = Object.keys(db.users).find(k => db.users[k] && db.users[k].uid === sessionUser.uid);
        if (emailKey) delete db.users[emailKey];
        delete db.cardsByUser[sessionUser.uid];
        saveDB(db);

        for (const [tok, sess] of sessions.entries()) {
          if (sess.uid === sessionUser.uid) sessions.delete(tok);
        }
        return sendJson(res, 200, { ok: true });
      } catch (err) {
        return sendJson(res, 500, { error: "Impossible de supprimer le compte." });
      }
    }

    if (req.method === "GET" && urlPath === "/api/cards") {
      const db = loadDB();
      const list = Array.isArray(db.cardsByUser[sessionUser.uid]) ? db.cardsByUser[sessionUser.uid] : [];
      return sendJson(res, 200, { cards: list });
    }

    if (req.method === "POST" && urlPath === "/api/cards") {
      try {
        const card = await parseBody(req);
        if (!card || !card.id) {
          return sendJson(res, 400, { error: "Données de carte invalides." });
        }
        const db = loadDB();
        const list = Array.isArray(db.cardsByUser[sessionUser.uid]) ? db.cardsByUser[sessionUser.uid] : [];
        const idx = list.findIndex(c => c.id === card.id);
        if (idx >= 0) list[idx] = card;
        else list.unshift(card);
        db.cardsByUser[sessionUser.uid] = list;
        saveDB(db);
        return sendJson(res, 200, { ok: true, card });
      } catch (err) {
        return sendJson(res, 400, { error: err.message || "Erreur lors de l'enregistrement de la carte." });
      }
    }

    if (req.method === "DELETE" && urlPath.startsWith("/api/cards/")) {
      const cardId = decodeURIComponent(urlPath.replace("/api/cards/", ""));
      const db = loadDB();
      const list = Array.isArray(db.cardsByUser[sessionUser.uid]) ? db.cardsByUser[sessionUser.uid] : [];
      db.cardsByUser[sessionUser.uid] = list.filter(c => c.id !== cardId);
      saveDB(db);
      return sendJson(res, 200, { ok: true });
    }

    return sendJson(res, 404, { error: "Route introuvable." });
  })().catch(err => {
    console.error("Erreur inattendue :", err);
    sendJson(res, 500, { error: "Erreur interne du serveur." });
  });
}

function startListening(port, attemptsLeft = 10) {
  const srv = http.createServer(handleRequest);

  srv.on("error", err => {
    if (err.code === "EADDRINUSE" && attemptsLeft > 0) {
      const nextPort = port + 1;
      console.warn(`Le port ${port} est déjà utilisé, essai sur le port ${nextPort}...`);
      startListening(nextPort, attemptsLeft - 1);
    } else {
      console.error("Impossible de démarrer le serveur :", err.message);
      process.exit(1);
    }
  });

  srv.listen(port, "0.0.0.0", () => {
    loadDB();
    const ips = getLocalIPs();
    console.log("==========================================================");
    console.log("ScanCard Pro Local démarré avec succès !");
    console.log(`Ordinateur : http://localhost:${port}`);
    if (ips.length > 0) {
      ips.forEach(ip => {
        console.log(`Téléphone  : http://${ip}:${port}  (même réseau Wi-Fi)`);
      });
    } else {
      console.log(`Téléphone  : http://<IP_DE_VOTRE_PC>:${port}  (même réseau Wi-Fi)`);
    }
    console.log("==========================================================");
  });
}

process.on("uncaughtException", err => {
  console.error("Exception non gérée :", err.message);
});

process.on("unhandledRejection", err => {
  console.error("Promesse rejetée :", err);
});

startListening(DEFAULT_PORT);
