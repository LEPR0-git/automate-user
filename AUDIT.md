# Portail VPS — revue du prototype

Ne pas déployer cette version. Les champs libres sont interpolés dans un script root et dans le HTML du tableau administrateur. Le script peut écraser authorized_keys sur un compte existant et le portail conserve les clés privées dans SQLite. Le volume Docker ne correspond pas automatiquement au chemin utilisé sur l’hôte. L’état approved confirme seulement la décision administrative.

Pour la mise en service, recevoir uniquement des clés publiques, séparer la décision du provisionnement, refuser les collisions avec les comptes existants et confier la création à un service local restreint avec journal et reprise sur erreur. Les secrets intégrés au ZIP ont été retirés de la copie publiée. Toute ancienne installation nécessite leur rotation.
