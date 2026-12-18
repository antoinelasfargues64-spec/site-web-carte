(function (global) {
  "use strict";

  const DB_NAME = "ScanCardInterneDB";
  const DB_VERSION = 1;
  const STORE_NAME = "cartes";
  const FALLBACK_KEY = "scancard_interne_fallback_v1";

  let memoryFallback = [];
  let dbInstance = null;

  function cloneData(data) {
    return JSON.parse(JSON.stringify(data));
  }

  function readFallback() {
    try {
      const raw = global.localStorage.getItem(FALLBACK_KEY);
      if (raw) {
        const parsed = JSON.parse(raw);
        if (Array.isArray(parsed)) {
          memoryFallback = parsed;
          return cloneData(memoryFallback);
        }
      }
    } catch (_) {
      // Ignore si localStorage est indisponible
    }
    return cloneData(memoryFallback);
  }

  function writeFallback(list) {
    memoryFallback = cloneData(list);
    try {
      global.localStorage.setItem(FALLBACK_KEY, JSON.stringify(memoryFallback));
    } catch (_) {
      // Ignore si quota dépassé ou bloqué
    }
  }

  function openDatabase() {
    return new Promise((resolve) => {
      if (dbInstance) {
        resolve(dbInstance);
        return;
      }
      if (!global.indexedDB) {
        resolve(null);
        return;
      }

      try {
        const req = global.indexedDB.open(DB_NAME, DB_VERSION);

        req.onupgradeneeded = (event) => {
          const db = event.target.result;
          if (!db.objectStoreNames.contains(STORE_NAME)) {
            const store = db.createObjectStore(STORE_NAME, { keyPath: "id" });
            store.createIndex("entreprise", "entreprise", { unique: false });
            store.createIndex("nom", "nom", { unique: false });
            store.createIndex("prenom", "prenom", { unique: false });
          }
        };

        req.onsuccess = (event) => {
          dbInstance = event.target.result;
          resolve(dbInstance);
        };

        req.onerror = () => {
          resolve(null);
        };
      } catch (_) {
        resolve(null);
      }
    });
  }

  async function enregistrerCarte(carte) {
    if (!carte || typeof carte !== "object") {
      throw new Error("Données de carte invalides.");
    }

    const fiche = {
      ...carte,
      id: carte.id || "carte_" + Date.now() + "_" + Math.random().toString(36).slice(2, 7),
      entreprise: String(carte.entreprise || carte.company || "Sans entreprise").trim(),
      nom: String(carte.nom || carte.lastName || "").trim(),
      prenom: String(carte.prenom || carte.firstName || "").trim(),
      majLe: Date.now()
    };

    const db = await openDatabase();
    if (db) {
      await new Promise((resolve, reject) => {
        const tx = db.transaction(STORE_NAME, "readwrite");
        tx.objectStore(STORE_NAME).put(fiche);
        tx.oncomplete = () => resolve();
        tx.onerror = () => reject(tx.error || new Error("Erreur écriture IndexedDB"));
      });
    }

    const current = readFallback();
    const idx = current.findIndex((item) => item.id === fiche.id);
    if (idx >= 0) current[idx] = fiche;
    else current.unshift(fiche);
    writeFallback(current);

    return fiche;
  }

  async function listerCartes() {
    const db = await openDatabase();
    if (db) {
      try {
        const rows = await new Promise((resolve, reject) => {
          const tx = db.transaction(STORE_NAME, "readonly");
          const req = tx.objectStore(STORE_NAME).getAll();
          req.onsuccess = () => resolve(req.result || []);
          req.onerror = () => reject(req.error || new Error("Erreur lecture IndexedDB"));
        });
        writeFallback(rows);
        return rows;
      } catch (_) {
        return readFallback();
      }
    }
    return readFallback();
  }

  async function listerTriees() {
    const liste = await listerCartes();
    return liste.sort((a, b) => {
      const cmpEnt = (a.entreprise || "").localeCompare(b.entreprise || "", "fr", { sensitivity: "base" });
      if (cmpEnt !== 0) return cmpEnt;
      const cmpNom = (a.nom || "").localeCompare(b.nom || "", "fr", { sensitivity: "base" });
      if (cmpNom !== 0) return cmpNom;
      return (a.prenom || "").localeCompare(b.prenom || "", "fr", { sensitivity: "base" });
    });
  }

  async function grouperParEntreprise() {
    const triees = await listerTriees();
    const groupes = {};
    for (const carte of triees) {
      const cle = carte.entreprise || "Sans entreprise";
      if (!groupes[cle]) groupes[cle] = [];
      groupes[cle].push(carte);
    }
    return groupes;
  }

  async function supprimerCarte(id) {
    const db = await openDatabase();
    if (db) {
      await new Promise((resolve, reject) => {
        const tx = db.transaction(STORE_NAME, "readwrite");
        tx.objectStore(STORE_NAME).delete(id);
        tx.oncomplete = () => resolve();
        tx.onerror = () => reject(tx.error || new Error("Erreur suppression IndexedDB"));
      });
    }
    const filtrée = readFallback().filter((item) => item.id !== id);
    writeFallback(filtrée);
  }

  async function viderBase() {
    const db = await openDatabase();
    if (db) {
      await new Promise((resolve, reject) => {
        const tx = db.transaction(STORE_NAME, "readwrite");
        tx.objectStore(STORE_NAME).clear();
        tx.oncomplete = () => resolve();
        tx.onerror = () => reject(tx.error || new Error("Erreur vidage IndexedDB"));
      });
    }
    writeFallback([]);
  }

  global.BaseInterne = {
    enregistrerCarte,
    listerCartes,
    listerTriees,
    grouperParEntreprise,
    supprimerCarte,
    viderBase
  };
})(typeof window !== "undefined" ? window : globalThis);