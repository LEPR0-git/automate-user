const express = require('express');
const sqlite3 = require('sqlite3').verbose();
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const cookieParser = require('cookie-parser');
const path = require('path');
const fs = require('fs');

const app = express();
const PORT = process.env.PORT || 3000;
const JWT_SECRET = process.env.JWT_SECRET;
if (!JWT_SECRET || !process.env.ADMIN_INITIAL_PASSWORD) throw new Error('Configurer JWT_SECRET et ADMIN_INITIAL_PASSWORD');

// Volume data path
const DATA_DIR = path.join(__dirname, 'data');
if (!fs.existsSync(DATA_DIR)) {
  fs.mkdirSync(DATA_DIR, { recursive: true });
}
const DB_PATH = path.join(DATA_DIR, 'vps_users.db');

app.use(express.json());
app.use(express.urlencoded({ extended: true }));
app.use(cookieParser());
app.use(express.static(path.join(__dirname, 'public')));
app.set('view engine', 'ejs');
app.set('views', path.join(__dirname, 'views'));

// Initialize Database
const db = new sqlite3.Database(DB_PATH, (err) => {
  if (err) console.error("Erreur DB:", err);
  else console.log("[+] SQLite connecté:", DB_PATH);
});

db.serialize(() => {
  db.run(`
    CREATE TABLE IF NOT EXISTS users (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      matricule TEXT UNIQUE NOT NULL,
      full_name TEXT NOT NULL,
      username TEXT UNIQUE NOT NULL,
      password_hash TEXT NOT NULL,
      role TEXT NOT NULL DEFAULT 'user',
      status TEXT NOT NULL DEFAULT 'pending',
      ssh_pub_key TEXT,
      ssh_priv_key TEXT,
      created_at DATETIME DEFAULT CURRENT_TIMESTAMP
    )
  `);

  db.get("SELECT * FROM users WHERE username = 'admin'", [], (err, row) => {
    if (!row) {
      const hash = bcrypt.hashSync(process.env.ADMIN_INITIAL_PASSWORD, 10);
      db.run(
        "INSERT INTO users (matricule, full_name, username, password_hash, role, status) VALUES (?, ?, ?, ?, ?, ?)",
        ['ADMIN001', 'Administrateur Système', 'admin', hash, 'admin', 'approved']
      );
      console.log("[+] Compte Administrateur créé");
    }
  });
});

// Middleware JWT Auth
function authenticateToken(req, res, next) {
  const token = req.cookies.token;
  if (!token) return res.redirect('/login');

  jwt.verify(token, JWT_SECRET, (err, user) => {
    if (err) return res.redirect('/login');
    req.user = user;
    next();
  });
}

function requireAdmin(req, res, next) {
  if (req.user && req.user.role === 'admin') {
    next();
  } else {
    res.status(403).send("Accès non autorisé.");
  }
}

// ROUTES

// 1. Page d'accueil / Inscription
app.get('/', (req, res) => {
  res.render('register');
});

// API Inscription
app.post('/api/register', (req, res) => {
  const { matricule, full_name, username, password } = req.body;

  if (!matricule || !full_name || !username || !password) {
    return res.status(400).json({ error: "Tous les champs sont obligatoires." });
  }

  const hash = bcrypt.hashSync(password, 10);

  db.run(
    "INSERT INTO users (matricule, full_name, username, password_hash) VALUES (?, ?, ?, ?)",
    [matricule.trim(), full_name.trim(), username.trim().toLowerCase(), hash],
    function (err) {
      if (err) {
        if (err.message.includes('UNIQUE constraint failed')) {
          return res.status(400).json({ error: "Le nom d'utilisateur ou le matricule existe déjà." });
        }
        return res.status(500).json({ error: "Erreur lors de l'enregistrement." });
      }
      return res.status(201).json({ message: "Compte créé avec succès ! En attente de validation par l'administrateur." });
    }
  );
});

// 2. Page de Connexion / Authentification
app.get('/login', (req, res) => {
  res.render('login');
});

app.post('/login', (req, res) => {
  const { username, password } = req.body;

  db.get("SELECT * FROM users WHERE username = ?", [username.trim().toLowerCase()], (err, user) => {
    if (err || !user) {
      return res.render('login', { error: "Identifiants invalides." });
    }

    if (!bcrypt.compareSync(password, user.password_hash)) {
      return res.render('login', { error: "Identifiants invalides." });
    }

    const token = jwt.sign(
      { id: user.id, username: user.username, role: user.role, matricule: user.matricule },
      JWT_SECRET,
      { expiresIn: '4h' }
    );

    res.cookie('token', token, { httpOnly: true, sameSite: 'strict' });

    if (user.role === 'admin') {
      res.redirect('/admin');
    } else {
      res.redirect('/profile');
    }
  });
});

// 3. Espace Membre / Profil Utilisateur
app.get('/profile', authenticateToken, (req, res) => {
  db.get("SELECT id, matricule, full_name, username, status, ssh_priv_key, created_at FROM users WHERE id = ?", [req.user.id], (err, user) => {
    if (err || !user) return res.redirect('/login');
    res.render('profile', { user });
  });
});

// Déconnexion
app.get('/logout', (req, res) => {
  res.clearCookie('token');
  res.redirect('/login');
});

// Téléchargement Clé Privée SSH
app.get('/download-key', authenticateToken, (req, res) => {
  db.get("SELECT username, status, ssh_priv_key FROM users WHERE id = ?", [req.user.id], (err, user) => {
    if (err || !user || user.status !== 'approved' || !user.ssh_priv_key) {
      return res.status(403).send("Votre clé SSH n'est pas encore disponible.");
    }

    res.setHeader('Content-Type', 'application/x-pem-file');
    res.setHeader('Content-Disposition', `attachment; filename="id_rsa_${user.username}"`);
    res.send(user.ssh_priv_key);
  });
});

// 4. Espace Administration
app.get('/admin', authenticateToken, requireAdmin, (req, res) => {
  res.render('admin');
});

// API Admin: Récupérer tous les membres
app.get('/api/admin/users', authenticateToken, requireAdmin, (req, res) => {
  db.all("SELECT id, matricule, full_name, username, status, created_at FROM users WHERE role != 'admin' ORDER BY created_at DESC", [], (err, rows) => {
    if (err) return res.status(500).json({ error: err.message });
    res.json(rows);
  });
});

// API Admin: Valider un utilisateur
app.post('/api/admin/approve/:id', authenticateToken, requireAdmin, (req, res) => {
  const userId = req.params.id;
  db.run("UPDATE users SET status = 'approved' WHERE id = ?", [userId], function (err) {
    if (err) return res.status(500).json({ error: err.message });
    res.json({ message: "Compte utilisateur approuvé." });
  });
});

// API Admin: Générer le script Bash d'application des clés SSH sur le VPS
app.post('/api/admin/generate-bash', authenticateToken, requireAdmin, (req, res) => {
  db.all("SELECT username, password_hash, full_name, status FROM users WHERE status = 'approved'", [], (err, users) => {
    if (err) return res.status(500).json({ error: err.message });

    let bashScript = `#!/bin/bash
# ==============================================================================
# SCRIPT AUTOMATIQUE DE CREATION DE COMPTES & GENERATION DE CLES SSH SYSTEME
# Généré le : $(date)
# ==============================================================================

set -e

# Vérification des privilèges Root
if [ "$EUID" -ne 0 ]; then
  echo "[!] Ce script doit être exécuté en tant que ROOT."
  exit 1
fi

echo "[+] Début de l'application des comptes utilisateurs sur le VPS..."

# Répertoire de partage des clés avec l'application Web (Volume Docker)
KEYS_DIR="/app/data/keys"
mkdir -p "$KEYS_DIR"

`;

    users.forEach(u => {
      const uname = u.username;
      const fname = u.full_name || uname;

      bashScript += `
# --- Compte : ${uname} ---
echo "[+] Traitement de l'utilisateur : ${uname}"
if id "${uname}" &>/dev/null; then
    echo "    Compte système ${uname} déjà existant."
else
    useradd -m -s /bin/bash -c "${fname}" "${uname}"
    echo "    Compte système ${uname} créé."
fi

USER_SSH_DIR="/home/${uname}/.ssh"
mkdir -p "$USER_SSH_DIR"
chmod 700 "$USER_SSH_DIR"

# Génération de la paire de clés SSH si elle n'existe pas encore
if [ ! -f "$USER_SSH_DIR/id_rsa" ]; then
    echo "    Génération de la paire de clés SSH RSA 2048 pour ${uname}..."
    ssh-keygen -t rsa -b 2048 -f "$USER_SSH_DIR/id_rsa" -N "" -q -C "${uname}@vps-lab"
    cat "$USER_SSH_DIR/id_rsa.pub" > "$USER_SSH_DIR/authorized_keys"
    chmod 600 "$USER_SSH_DIR/authorized_keys"
    chmod 600 "$USER_SSH_DIR/id_rsa"
    chmod 644 "$USER_SSH_DIR/id_rsa.pub"
    chown -R "${uname}:${uname}" "$USER_SSH_DIR"

    # Copie vers le volume partagé pour mise en base de données par l'app Web
    cp "$USER_SSH_DIR/id_rsa" "$KEYS_DIR/id_rsa_${uname}"
    cp "$USER_SSH_DIR/id_rsa.pub" "$KEYS_DIR/id_rsa_${uname}.pub"
    echo "    Clés générées et copiées dans $KEYS_DIR."
else
    echo "    Clés SSH déjà configurées pour ${uname}."
fi
`;
    });

    bashScript += `
echo ""
echo "[+] Maintien des permissions et mise à jour de la base de données de l'application..."
# Exécution du script de synchronisation interne si disponible
echo "[+] Opération terminée avec succès !"
`;

    res.setHeader('Content-Type', 'text/x-shellscript');
    res.setHeader('Content-Disposition', 'attachment; filename="apply_vps_users.sh"');
    res.send(bashScript);
  });
});

// API Admin / Sync: Importer une clé privée générée depuis le VPS dans la DB
app.post('/api/admin/sync-keys', authenticateToken, requireAdmin, (req, res) => {
  const KEYS_DIR = path.join(DATA_DIR, 'keys');
  if (!fs.existsSync(KEYS_DIR)) {
    return res.json({ message: "Aucune nouvelle clé dans le dossier partagé." });
  }

  const files = fs.readdirSync(KEYS_DIR);
  let updatedCount = 0;

  files.forEach(file => {
    if (file.startsWith('id_rsa_') && !file.endsWith('.pub')) {
      const username = file.replace('id_rsa_', '');
      const privKeyContent = fs.readFileSync(path.join(KEYS_DIR, file), 'utf8');
      const pubKeyPath = path.join(KEYS_DIR, `${file}.pub`);
      const pubKeyContent = fs.existsSync(pubKeyPath) ? fs.readFileSync(pubKeyPath, 'utf8') : '';

      db.run("UPDATE users SET ssh_priv_key = ?, ssh_pub_key = ? WHERE username = ?", [privKeyContent, pubKeyContent, username], function (err) {
        if (!err && this.changes > 0) updatedCount++;
      });
    }
  });

  res.json({ message: `Synchronisation réussie. ${updatedCount} clés synchronisées.` });
});

app.listen(PORT, () => {
  console.log(`[+] Serveur Node.js à l'écoute sur le port ${PORT}`);
});
