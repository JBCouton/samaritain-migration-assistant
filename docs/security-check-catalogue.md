# Security Check — Catalogue définitif des vérifications

> Spec validée avec JB. Principe directeur : **zéro faux positif**. Un outil
> gratuit qui sert la crédibilité de Samaritain Security ne peut pas « crier au
> loup ». Mieux vaut moins de checks incontestables que beaucoup de checks
> bruyants. « Simple et efficace. »

## Méthode : hybride, classé par niveau de fiabilité

| Niveau | Icône | Source | Faux positif possible ? |
|---|---|---|---|
| Déterministe | 🔍 | Lecture directe de la config WP (constantes, DB, filesystem) | **Non, jamais** |
| HTTP de contenu | 🌐 | L'endpoint fuit des données ou non (résultat binaire dans le corps) | Quasi nul |
| Header/fichier | ⚠️ | Dépend du serveur web + CDN/WAF en façade | Élevé → garde-fous obligatoires |

## Les 4 garde-fous anti-faux-positif (règles d'implémentation)

1. **Jamais de verdict sur le code HTTP seul.** Validation par **signature de
   contenu** obligatoire :
   - `.git/HEAD` → doit contenir `ref:`
   - `.env` → doit matcher `^[A-Z0-9_]+=`
   - dump SQL → doit contenir `CREATE TABLE` ou `INSERT INTO`
   - `readme.html` / `license.txt` → doit contenir une signature « WordPress »
   - Pas de signature attendue = **pas d'alerte** (protège du soft-404 qui
     renvoie `200` sur tout).
2. **Détection CDN/WAF → neutralisation des headers.** Si présence de
   `Cf-Ray`, `Server: cloudflare`, `X-Served-By`, `X-Sucuri-*`… alors les checks
   de headers passent en statut **« non vérifiable depuis le serveur, à
   confirmer »** — jamais en échec. (Le loopback peut court-circuiter ou
   traverser le CDN selon le DNS du serveur : imprévisible.)
3. **Headers = best-practice à faible poids.** Jamais de criticité Haute sur un
   check de catégorie ⚠️.
4. **Endpoint REST users : flaguer seulement si fuite réelle.** Tableau non vide
   contenant ≥1 entrée avec `slug`/`name`. `[]` n'est pas une fuite.

---

## Catalogue

### 🔍 Cœur déterministe — le socle (0 faux positif garanti)

| Check | Crit. | Note d'implémentation |
|---|---|---|
| `WP_DEBUG` à `true` en prod | Moyenne | constante |
| `WP_DEBUG_DISPLAY` actif | Haute | fuite d'erreurs à l'écran |
| `DISALLOW_FILE_EDIT` non défini | Moyenne | éditeur de code admin |
| `FORCE_SSL_ADMIN` non défini | Moyenne | constante |
| Clés SALT par défaut / absentes | Moyenne | compare aux placeholders connus |
| Permissions `wp-config.php` trop larges | Moyenne | `stat`, alerte si group/other r/w |
| Core à jour | Haute | données officielles WP |
| Plugins à jour | Haute | `get_plugin_updates()` |
| Thèmes à jour | Moyenne | `get_theme_updates()` |
| Plugins / thèmes inactifs installés | Faible | surface d'attaque |
| Auto-updates de sécurité activées | Moyenne | filtres / options |
| User `admin` existe | Moyenne | username par défaut |
| Site URL en `https` | Moyenne | `home_url()` |
| Brute-force / 2FA / limitation login | Haute | **issu du Module B** (extension de sécu détectée) |

### 🌐 HTTP de contenu — fiable (résultat binaire, validé par contenu)

| Check | Crit. | Note d'implémentation |
|---|---|---|
| Énumération users `?author=1` | Moyenne | redirige vers `/author/<slug>` |
| Énumération users REST `/wp-json/wp/v2/users` | Moyenne | tableau non vide (cf. garde-fou 4) |
| XML-RPC `xmlrpc.php` répond | Moyenne | POST `system.listMethods` |
| XML-RPC `system.multicall` actif | Haute | amplification brute-force |
| XML-RPC `pingback.ping` actif | Moyenne | DDoS/SSRF par réflexion |
| Login URL par défaut accessible | Moyenne | `wp-login.php` sans redirection |
| `readme.html` accessible | Faible | signature WordPress |
| `license.txt` accessible | Faible | signature WordPress |
| Version WP exposée | Faible | lue dans le contenu réel (meta/flux) |

### ⚠️ Header/fichier — gardés avec garde-fous

| Check | Crit. | Garde-fou |
|---|---|---|
| `X-Frame-Options` | Faible | neutralisé si CDN |
| `X-Content-Type-Options` | Faible | neutralisé si CDN |
| `Referrer-Policy` | Faible | neutralisé si CDN |
| `Permissions-Policy` | Faible | neutralisé si CDN |
| `Content-Security-Policy` | Faible | neutralisé si CDN |
| `Strict-Transport-Security` (HSTS) | Faible | neutralisé si CDN |
| `/.git/` exposé | Moyenne | signature `ref:` |
| `/.env` exposé | Moyenne | signature `CLÉ=valeur` |
| Backups `wp-config.php~`, `.bak`, `.swp` | Moyenne | signature `<?php`/`DB_` |
| `debug.log` accessible | Moyenne | signature ligne de log PHP |
| Dump SQL exposé | Moyenne | signature `CREATE TABLE` |

### ❌ Écartés (imprévisibles ou bruit marketing faible)

Énumération via RSS / oEmbed / sitemap (redondant avec `?author`), query-strings
`?ver=`, RSD / WLW manifest, préfixe de table `wp_`, directory listing.

---

## Scoring

- Score sur 100, **pondéré par criticité** (pas un simple comptage) :
  Haute = −15, Moyenne = −7, Faible = −3. Plancher à 0.
- Converti en note /10 + lettre A–F.
- Un seul trou « Haute » doit faire mal au score (urgence ressentie = argument
  de conversion).
- Les checks ⚠️ neutralisés (CDN) ne pénalisent pas le score : statut neutre.

## Exécution

- **Scan asynchrone par lots** (AJAX + barre de progression) pour ne pas bloquer
  l'admin sur ~20 checks dont des requêtes loopback.
- Cache du dernier résultat.
- Chaque problème détecté → description, impact, **et** la fonctionnalité
  Samaritain Security qui y répond (argument de conversion).
