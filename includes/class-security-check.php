<?php
/**
 * Orchestrateur de l'audit de sécurité (Module A — config WordPress).
 *
 * Principe directeur : ZÉRO faux positif. Voir docs/security-check-catalogue.md.
 * Trois niveaux de fiabilité (cf. Check_Result::TIER_*) :
 *   🔍 déterministe  : lecture directe de la config WP.
 *   🌐 http_content  : l'endpoint fuit des données ou non (validé par contenu).
 *   ⚠️ http_header   : sensible CDN/WAF → garde-fous (signature + neutralisation).
 *
 * @package Samaritain\MigrationAssistant
 */

namespace Samaritain\MigrationAssistant;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Classe Security_Check.
 */
class Security_Check {

	/**
	 * Cache de la détection CDN/WAF (null = pas encore testé).
	 *
	 * @var bool|null
	 */
	private $behind_cdn = null;

	/**
	 * Cache de la sonde XML-RPC : array{enabled:bool, methods:string[]}|null.
	 *
	 * @var array|null
	 */
	private $xmlrpc = null;

	/**
	 * Cache du corps de la page d'accueil (une seule requête réutilisée).
	 *
	 * @var string|null
	 */
	private $home_body = null;

	// ----------------------------------------------------------------- API.

	/**
	 * Définitions des checks : id => méta + méthode.
	 *
	 * Le champ `feature` (fonctionnalité Samaritain qui corrige) est PROVISOIRE :
	 * à aligner sur les 21 fonctionnalités réelles dès réception du source.
	 *
	 * @return array<string,array<string,string>>
	 */
	public function definitions() {
		$D = Check_Result::TIER_DETERMINISTIC;
		$C = Check_Result::TIER_HTTP_CONTENT;
		$H = Check_Result::TIER_HTTP_HEADER;
		$hi = Check_Result::SEVERITY_HIGH;
		$me = Check_Result::SEVERITY_MEDIUM;
		$lo = Check_Result::SEVERITY_LOW;

		// Le champ `feature` référence le NOM RÉEL d'une fonctionnalité Samaritain
		// Security (cf. includes/features/*). `feature_id` est l'identifiant de la
		// feature pour un futur lien direct vers son réglage. Chaîne vide = aucune
		// fonctionnalité Samaritain ne corrige ce point (on n'invente pas de promesse).
		return array(
			// 🔍 Déterministe.
			'wp_debug'            => array( 'label' => __( 'Mode debug en production', 'samaritain-migration-assistant' ), 'category' => 'hardening', 'tier' => $D, 'severity' => $me, 'feature' => __( 'Protection mode debug', 'samaritain-migration-assistant' ), 'feature_id' => 'debug_protection', 'method' => 'check_wp_debug' ),
			'wp_debug_display'    => array( 'label' => __( 'Affichage des erreurs PHP', 'samaritain-migration-assistant' ), 'category' => 'hardening', 'tier' => $D, 'severity' => $hi, 'feature' => __( 'Protection mode debug', 'samaritain-migration-assistant' ), 'feature_id' => 'debug_protection', 'method' => 'check_wp_debug_display' ),
			'disallow_file_edit'  => array( 'label' => __( 'Éditeur de fichiers de l’admin', 'samaritain-migration-assistant' ), 'category' => 'hardening', 'tier' => $D, 'severity' => $me, 'feature' => __( 'Protection éditeur de fichiers', 'samaritain-migration-assistant' ), 'feature_id' => 'file_edit_protection', 'method' => 'check_disallow_file_edit' ),
			'force_ssl_admin'     => array( 'label' => __( 'HTTPS forcé sur l’administration', 'samaritain-migration-assistant' ), 'category' => 'transport', 'tier' => $D, 'severity' => $me, 'feature' => __( 'Forcer HTTPS', 'samaritain-migration-assistant' ), 'feature_id' => 'force_https', 'method' => 'check_force_ssl_admin' ),
			'salt_keys'           => array( 'label' => __( 'Clés de sécurité (salts)', 'samaritain-migration-assistant' ), 'category' => 'hardening', 'tier' => $D, 'severity' => $me, 'feature' => __( 'Régénération des clés de salage', 'samaritain-migration-assistant' ), 'feature_id' => 'salt_auto_regen', 'method' => 'check_salt_keys' ),
			'wp_config_perms'     => array( 'label' => __( 'Permissions de wp-config.php', 'samaritain-migration-assistant' ), 'category' => 'hardening', 'tier' => $D, 'severity' => $me, 'feature' => '', 'feature_id' => '', 'method' => 'check_wp_config_perms' ),
			'core_update'         => array( 'label' => __( 'Cœur WordPress à jour', 'samaritain-migration-assistant' ), 'category' => 'hardening', 'tier' => $D, 'severity' => $hi, 'feature' => '', 'feature_id' => '', 'method' => 'check_core_update' ),
			'plugin_updates'      => array( 'label' => __( 'Extensions à jour', 'samaritain-migration-assistant' ), 'category' => 'hardening', 'tier' => $D, 'severity' => $hi, 'feature' => '', 'feature_id' => '', 'method' => 'check_plugin_updates' ),
			'theme_updates'       => array( 'label' => __( 'Thèmes à jour', 'samaritain-migration-assistant' ), 'category' => 'hardening', 'tier' => $D, 'severity' => $me, 'feature' => '', 'feature_id' => '', 'method' => 'check_theme_updates' ),
			'inactive_extensions' => array( 'label' => __( 'Extensions / thèmes inactifs', 'samaritain-migration-assistant' ), 'category' => 'hardening', 'tier' => $D, 'severity' => $lo, 'feature' => '', 'feature_id' => '', 'method' => 'check_inactive_extensions' ),
			'admin_user'          => array( 'label' => __( 'Compte « admin » par défaut', 'samaritain-migration-assistant' ), 'category' => 'auth', 'tier' => $D, 'severity' => $me, 'feature' => __( 'Liste noire de noms d’utilisateurs', 'samaritain-migration-assistant' ), 'feature_id' => 'username_blacklist', 'method' => 'check_admin_user' ),
			'site_https'          => array( 'label' => __( 'Site servi en HTTPS', 'samaritain-migration-assistant' ), 'category' => 'transport', 'tier' => $D, 'severity' => $me, 'feature' => __( 'Forcer HTTPS', 'samaritain-migration-assistant' ), 'feature_id' => 'force_https', 'method' => 'check_site_https' ),

			// 🌐 HTTP de contenu.
			'author_enum'         => array( 'label' => __( 'Énumération des utilisateurs (auteur)', 'samaritain-migration-assistant' ), 'category' => 'users', 'tier' => $C, 'severity' => $me, 'feature' => __( 'Protection énumération utilisateurs', 'samaritain-migration-assistant' ), 'feature_id' => 'user_enumeration', 'method' => 'check_author_enum' ),
			'rest_users'          => array( 'label' => __( 'API REST : liste des utilisateurs', 'samaritain-migration-assistant' ), 'category' => 'users', 'tier' => $C, 'severity' => $me, 'feature' => __( 'Protection énumération utilisateurs', 'samaritain-migration-assistant' ), 'feature_id' => 'user_enumeration', 'method' => 'check_rest_users' ),
			'xmlrpc_enabled'      => array( 'label' => __( 'XML-RPC actif', 'samaritain-migration-assistant' ), 'category' => 'xmlrpc', 'tier' => $C, 'severity' => $me, 'feature' => __( 'Protection XML-RPC', 'samaritain-migration-assistant' ), 'feature_id' => 'xmlrpc_protection', 'method' => 'check_xmlrpc_enabled' ),
			'xmlrpc_multicall'    => array( 'label' => __( 'XML-RPC system.multicall', 'samaritain-migration-assistant' ), 'category' => 'xmlrpc', 'tier' => $C, 'severity' => $hi, 'feature' => __( 'Protection XML-RPC', 'samaritain-migration-assistant' ), 'feature_id' => 'xmlrpc_protection', 'method' => 'check_xmlrpc_multicall' ),
			'xmlrpc_pingback'     => array( 'label' => __( 'XML-RPC pingback', 'samaritain-migration-assistant' ), 'category' => 'xmlrpc', 'tier' => $C, 'severity' => $me, 'feature' => __( 'Désactiver Pingbacks', 'samaritain-migration-assistant' ), 'feature_id' => 'disable_pingbacks', 'method' => 'check_xmlrpc_pingback' ),
			'login_url'           => array( 'label' => __( 'URL de connexion par défaut', 'samaritain-migration-assistant' ), 'category' => 'auth', 'tier' => $C, 'severity' => $me, 'feature' => __( 'Masquer la page de connexion', 'samaritain-migration-assistant' ), 'feature_id' => 'hide_login', 'method' => 'check_login_url' ),
			'readme_html'         => array( 'label' => __( 'Fichier readme.html exposé', 'samaritain-migration-assistant' ), 'category' => 'fingerprint', 'tier' => $C, 'severity' => $lo, 'feature' => __( 'Masquer la version WordPress', 'samaritain-migration-assistant' ), 'feature_id' => 'version_hiding', 'method' => 'check_readme_html' ),
			'license_txt'         => array( 'label' => __( 'Fichier license.txt exposé', 'samaritain-migration-assistant' ), 'category' => 'fingerprint', 'tier' => $C, 'severity' => $lo, 'feature' => __( 'Masquer la version WordPress', 'samaritain-migration-assistant' ), 'feature_id' => 'version_hiding', 'method' => 'check_license_txt' ),
			'wp_version'          => array( 'label' => __( 'Version de WordPress exposée', 'samaritain-migration-assistant' ), 'category' => 'fingerprint', 'tier' => $C, 'severity' => $lo, 'feature' => __( 'Masquer la version WordPress', 'samaritain-migration-assistant' ), 'feature_id' => 'version_hiding', 'method' => 'check_wp_version' ),

			// ⚠️ Header / fichier (garde-fous).
			'security_headers'    => array( 'label' => __( 'En-têtes HTTP de sécurité', 'samaritain-migration-assistant' ), 'category' => 'headers', 'tier' => $H, 'severity' => $lo, 'feature' => __( 'En-têtes de sécurité', 'samaritain-migration-assistant' ), 'feature_id' => 'security_headers', 'method' => 'check_security_headers' ),
			'git_exposed'         => array( 'label' => __( 'Dossier .git exposé', 'samaritain-migration-assistant' ), 'category' => 'files', 'tier' => $H, 'severity' => $me, 'feature' => '', 'feature_id' => '', 'method' => 'check_git_exposed' ),
			'env_exposed'         => array( 'label' => __( 'Fichier .env exposé', 'samaritain-migration-assistant' ), 'category' => 'files', 'tier' => $H, 'severity' => $me, 'feature' => '', 'feature_id' => '', 'method' => 'check_env_exposed' ),
			'debug_log_exposed'   => array( 'label' => __( 'Fichier debug.log exposé', 'samaritain-migration-assistant' ), 'category' => 'files', 'tier' => $H, 'severity' => $me, 'feature' => __( 'Protection mode debug', 'samaritain-migration-assistant' ), 'feature_id' => 'debug_protection', 'method' => 'check_debug_log_exposed' ),
			'config_backup'       => array( 'label' => __( 'Sauvegarde de wp-config exposée', 'samaritain-migration-assistant' ), 'category' => 'files', 'tier' => $H, 'severity' => $me, 'feature' => __( 'Pare-feu 8G', 'samaritain-migration-assistant' ), 'feature_id' => 'firewall_8g', 'method' => 'check_config_backup' ),
		);
	}

	/**
	 * Liste ordonnée des identifiants de checks (pour le scan par lots).
	 *
	 * @return string[]
	 */
	public function get_check_ids() {
		return array_keys( $this->definitions() );
	}

	/**
	 * Exécute un check par son identifiant.
	 *
	 * @param string $id Identifiant.
	 * @return Check_Result|null
	 */
	public function run_check( $id ) {
		$defs = $this->definitions();
		if ( ! isset( $defs[ $id ] ) ) {
			return null;
		}
		$method = $defs[ $id ]['method'];
		if ( ! method_exists( $this, $method ) ) {
			return null;
		}
		return $this->{$method}();
	}

	/**
	 * Exécute un lot de checks.
	 *
	 * @param string[] $ids Identifiants ; vide = tous.
	 * @return Check_Result[]
	 */
	public function run( array $ids = array() ) {
		if ( empty( $ids ) ) {
			$ids = $this->get_check_ids();
		}
		$results = array();
		foreach ( $ids as $id ) {
			$res = $this->run_check( $id );
			if ( $res instanceof Check_Result ) {
				$results[] = $res;
			}
		}
		return $results;
	}

	/**
	 * Calcule le score pondéré à partir d'un ensemble de résultats.
	 *
	 * @param Check_Result[] $results Résultats.
	 * @return array<string,mixed>
	 */
	public function score( array $results ) {
		$score  = 100;
		$counts = array( 'high' => 0, 'medium' => 0, 'low' => 0 );
		$fails  = 0;

		foreach ( $results as $r ) {
			if ( $r->is_fail() ) {
				$score -= $r->penalty();
				++$fails;
				if ( isset( $counts[ $r->severity ] ) ) {
					++$counts[ $r->severity ];
				}
			}
		}

		$score = max( 0, $score );

		if ( $score >= 90 ) {
			$letter = 'A';
		} elseif ( $score >= 80 ) {
			$letter = 'B';
		} elseif ( $score >= 70 ) {
			$letter = 'C';
		} elseif ( $score >= 60 ) {
			$letter = 'D';
		} elseif ( $score >= 50 ) {
			$letter = 'E';
		} else {
			$letter = 'F';
		}

		return array(
			'score'    => $score,
			'out_of_10' => round( $score / 10, 1 ),
			'letter'   => $letter,
			'fails'    => $fails,
			'counts'   => $counts,
		);
	}

	// ------------------------------------------------- Checks déterministes.

	/**
	 * @return Check_Result
	 */
	private function check_wp_debug() {
		$on = defined( 'WP_DEBUG' ) && WP_DEBUG;
		return $this->result(
			'wp_debug',
			$on ? Check_Result::STATUS_FAIL : Check_Result::STATUS_PASS,
			$on ? __( 'WP_DEBUG est activé.', 'samaritain-migration-assistant' ) : __( 'WP_DEBUG est désactivé.', 'samaritain-migration-assistant' ),
			$on ? __( 'Le mode debug peut révéler des chemins serveur et des détails techniques exploitables.', 'samaritain-migration-assistant' ) : ''
		);
	}

	/**
	 * @return Check_Result
	 */
	private function check_wp_debug_display() {
		$debug   = defined( 'WP_DEBUG' ) && WP_DEBUG;
		$display = ! defined( 'WP_DEBUG_DISPLAY' ) || WP_DEBUG_DISPLAY; // défaut = true si WP_DEBUG.
		$leaking = $debug && $display;
		return $this->result(
			'wp_debug_display',
			$leaking ? Check_Result::STATUS_FAIL : Check_Result::STATUS_PASS,
			$leaking ? __( 'Les erreurs PHP peuvent s’afficher publiquement.', 'samaritain-migration-assistant' ) : __( 'Les erreurs PHP ne sont pas affichées.', 'samaritain-migration-assistant' ),
			$leaking ? __( 'Des erreurs affichées à l’écran exposent chemins, versions et requêtes aux visiteurs.', 'samaritain-migration-assistant' ) : ''
		);
	}

	/**
	 * @return Check_Result
	 */
	private function check_disallow_file_edit() {
		$blocked = defined( 'DISALLOW_FILE_EDIT' ) && DISALLOW_FILE_EDIT;
		return $this->result(
			'disallow_file_edit',
			$blocked ? Check_Result::STATUS_PASS : Check_Result::STATUS_FAIL,
			$blocked ? __( 'L’éditeur de fichiers de l’admin est désactivé.', 'samaritain-migration-assistant' ) : __( 'L’éditeur de fichiers de l’admin est actif.', 'samaritain-migration-assistant' ),
			$blocked ? '' : __( 'Un compte admin compromis peut injecter du code via l’éditeur de thèmes/extensions.', 'samaritain-migration-assistant' )
		);
	}

	/**
	 * @return Check_Result
	 */
	private function check_force_ssl_admin() {
		$forced = defined( 'FORCE_SSL_ADMIN' ) && FORCE_SSL_ADMIN;
		return $this->result(
			'force_ssl_admin',
			$forced ? Check_Result::STATUS_PASS : Check_Result::STATUS_FAIL,
			$forced ? __( 'FORCE_SSL_ADMIN est activé.', 'samaritain-migration-assistant' ) : __( 'FORCE_SSL_ADMIN n’est pas activé.', 'samaritain-migration-assistant' ),
			$forced ? '' : __( 'Sans HTTPS forcé sur l’admin, les identifiants peuvent transiter en clair.', 'samaritain-migration-assistant' )
		);
	}

	/**
	 * @return Check_Result
	 */
	private function check_salt_keys() {
		$keys        = array( 'AUTH_KEY', 'SECURE_AUTH_KEY', 'LOGGED_IN_KEY', 'NONCE_KEY', 'AUTH_SALT', 'SECURE_AUTH_SALT', 'LOGGED_IN_SALT', 'NONCE_SALT' );
		$placeholder = 'put your unique phrase here';
		$weak        = false;
		foreach ( $keys as $k ) {
			if ( ! defined( $k ) || '' === constant( $k ) || $placeholder === constant( $k ) ) {
				$weak = true;
				break;
			}
		}
		return $this->result(
			'salt_keys',
			$weak ? Check_Result::STATUS_FAIL : Check_Result::STATUS_PASS,
			$weak ? __( 'Une ou plusieurs clés de sécurité sont absentes ou par défaut.', 'samaritain-migration-assistant' ) : __( 'Les clés de sécurité sont définies.', 'samaritain-migration-assistant' ),
			$weak ? __( 'Des clés faibles facilitent le détournement de sessions et de cookies d’authentification.', 'samaritain-migration-assistant' ) : ''
		);
	}

	/**
	 * @return Check_Result
	 */
	private function check_wp_config_perms() {
		$path = ABSPATH . 'wp-config.php';
		if ( ! @file_exists( $path ) || '\\' === DIRECTORY_SEPARATOR ) {
			// Hors racine standard, ou Windows (permissions POSIX non fiables).
			return $this->result( 'wp_config_perms', Check_Result::STATUS_NEUTRAL, __( 'Permissions non vérifiables sur cet environnement.', 'samaritain-migration-assistant' ) );
		}
		$perms = @fileperms( $path );
		if ( false === $perms ) {
			return $this->result( 'wp_config_perms', Check_Result::STATUS_NEUTRAL, __( 'Permissions non lisibles.', 'samaritain-migration-assistant' ) );
		}
		$perms &= 0777;
		// Trop large = lisible/inscriptible par le groupe ou les autres.
		$too_open = (bool) ( $perms & 0077 );
		return $this->result(
			'wp_config_perms',
			$too_open ? Check_Result::STATUS_FAIL : Check_Result::STATUS_PASS,
			$too_open
				/* translators: %o = permissions octales. */
				? sprintf( __( 'wp-config.php a des permissions trop larges (%o).', 'samaritain-migration-assistant' ), $perms )
				: __( 'Les permissions de wp-config.php sont restrictives.', 'samaritain-migration-assistant' ),
			$too_open ? __( 'Un autre utilisateur du serveur pourrait lire vos identifiants de base de données.', 'samaritain-migration-assistant' ) : ''
		);
	}

	/**
	 * @return Check_Result
	 */
	private function check_core_update() {
		require_once ABSPATH . 'wp-admin/includes/update.php';
		$updates = function_exists( 'get_core_updates' ) ? get_core_updates() : array();
		if ( empty( $updates ) || ! isset( $updates[0]->response ) ) {
			return $this->result( 'core_update', Check_Result::STATUS_NEUTRAL, __( 'État des mises à jour du cœur inconnu (jamais vérifié).', 'samaritain-migration-assistant' ) );
		}
		$outdated = ( 'upgrade' === $updates[0]->response );
		return $this->result(
			'core_update',
			$outdated ? Check_Result::STATUS_FAIL : Check_Result::STATUS_PASS,
			$outdated ? __( 'Une mise à jour du cœur WordPress est disponible.', 'samaritain-migration-assistant' ) : __( 'Le cœur WordPress est à jour.', 'samaritain-migration-assistant' ),
			$outdated ? __( 'Les versions obsolètes du cœur contiennent des vulnérabilités publiquement connues.', 'samaritain-migration-assistant' ) : ''
		);
	}

	/**
	 * @return Check_Result
	 */
	private function check_plugin_updates() {
		require_once ABSPATH . 'wp-admin/includes/plugin.php';
		require_once ABSPATH . 'wp-admin/includes/update.php';
		$updates = function_exists( 'get_plugin_updates' ) ? get_plugin_updates() : array();
		$count   = is_array( $updates ) ? count( $updates ) : 0;
		return $this->result(
			'plugin_updates',
			$count > 0 ? Check_Result::STATUS_FAIL : Check_Result::STATUS_PASS,
			$count > 0
				/* translators: %d = nombre d'extensions. */
				? sprintf( _n( '%d extension nécessite une mise à jour.', '%d extensions nécessitent une mise à jour.', $count, 'samaritain-migration-assistant' ), $count )
				: __( 'Toutes les extensions sont à jour.', 'samaritain-migration-assistant' ),
			$count > 0 ? __( 'Les extensions obsolètes sont le premier vecteur de compromission des sites WordPress.', 'samaritain-migration-assistant' ) : ''
		);
	}

	/**
	 * @return Check_Result
	 */
	private function check_theme_updates() {
		require_once ABSPATH . 'wp-admin/includes/update.php';
		$updates = function_exists( 'get_theme_updates' ) ? get_theme_updates() : array();
		$count   = is_array( $updates ) ? count( $updates ) : 0;
		return $this->result(
			'theme_updates',
			$count > 0 ? Check_Result::STATUS_FAIL : Check_Result::STATUS_PASS,
			$count > 0
				/* translators: %d = nombre de thèmes. */
				? sprintf( _n( '%d thème nécessite une mise à jour.', '%d thèmes nécessitent une mise à jour.', $count, 'samaritain-migration-assistant' ), $count )
				: __( 'Tous les thèmes sont à jour.', 'samaritain-migration-assistant' ),
			$count > 0 ? __( 'Un thème obsolète, même inactif, peut contenir une faille exploitable.', 'samaritain-migration-assistant' ) : ''
		);
	}

	/**
	 * @return Check_Result
	 */
	private function check_inactive_extensions() {
		require_once ABSPATH . 'wp-admin/includes/plugin.php';
		$all     = function_exists( 'get_plugins' ) ? get_plugins() : array();
		$active  = (array) get_option( 'active_plugins', array() );
		$network = is_multisite() ? array_keys( (array) get_site_option( 'active_sitewide_plugins', array() ) ) : array();
		$active  = array_merge( $active, $network );
		$inactive_plugins = max( 0, count( $all ) - count( array_unique( $active ) ) );
		$inactive_themes  = max( 0, count( wp_get_themes() ) - 1 );

		$total = $inactive_plugins + $inactive_themes;
		return $this->result(
			'inactive_extensions',
			$total > 0 ? Check_Result::STATUS_FAIL : Check_Result::STATUS_PASS,
			$total > 0
				/* translators: 1: extensions inactives, 2: thèmes inactifs. */
				? sprintf( __( '%1$d extension(s) et %2$d thème(s) inactifs sont installés.', 'samaritain-migration-assistant' ), $inactive_plugins, $inactive_themes )
				: __( 'Aucune extension ni thème inactif superflu.', 'samaritain-migration-assistant' ),
			$total > 0 ? __( 'Le code inactif reste exécutable par une URL directe et élargit la surface d’attaque.', 'samaritain-migration-assistant' ) : ''
		);
	}

	/**
	 * @return Check_Result
	 */
	private function check_admin_user() {
		$exists = username_exists( 'admin' );
		return $this->result(
			'admin_user',
			$exists ? Check_Result::STATUS_FAIL : Check_Result::STATUS_PASS,
			$exists ? __( 'Un compte nommé « admin » existe.', 'samaritain-migration-assistant' ) : __( 'Aucun compte « admin » par défaut.', 'samaritain-migration-assistant' ),
			$exists ? __( 'Le login « admin » est la première cible des attaques par force brute.', 'samaritain-migration-assistant' ) : ''
		);
	}

	/**
	 * @return Check_Result
	 */
	private function check_site_https() {
		$scheme = wp_parse_url( home_url(), PHP_URL_SCHEME );
		$secure = ( 'https' === $scheme );
		return $this->result(
			'site_https',
			$secure ? Check_Result::STATUS_PASS : Check_Result::STATUS_FAIL,
			$secure ? __( 'Le site est servi en HTTPS.', 'samaritain-migration-assistant' ) : __( 'Le site n’est pas servi en HTTPS.', 'samaritain-migration-assistant' ),
			$secure ? '' : __( 'Sans HTTPS, tout le trafic (y compris les connexions) circule en clair.', 'samaritain-migration-assistant' )
		);
	}

	// ----------------------------------------------- Checks HTTP de contenu.

	/**
	 * @return Check_Result
	 */
	private function check_author_enum() {
		$resp = $this->http_get( home_url( '/?author=1' ), array( 'redirection' => 0 ) );
		if ( is_wp_error( $resp ) ) {
			return $this->result( 'author_enum', Check_Result::STATUS_NEUTRAL, __( 'Test non concluant (requête échouée).', 'samaritain-migration-assistant' ) );
		}
		$code = (int) wp_remote_retrieve_response_code( $resp );
		$loc  = (string) wp_remote_retrieve_header( $resp, 'location' );
		$leak = in_array( $code, array( 301, 302 ), true ) && false !== strpos( $loc, '/author/' );
		return $this->result(
			'author_enum',
			$leak ? Check_Result::STATUS_FAIL : Check_Result::STATUS_PASS,
			$leak ? __( '/?author=1 redirige et révèle un identifiant de connexion.', 'samaritain-migration-assistant' ) : __( 'L’énumération par auteur ne révèle pas d’identifiant.', 'samaritain-migration-assistant' ),
			$leak ? __( 'L’identifiant exposé fournit la moitié des informations nécessaires à une attaque par force brute.', 'samaritain-migration-assistant' ) : ''
		);
	}

	/**
	 * @return Check_Result
	 */
	private function check_rest_users() {
		$resp = $this->http_get( rest_url( 'wp/v2/users' ) );
		if ( is_wp_error( $resp ) ) {
			return $this->result( 'rest_users', Check_Result::STATUS_NEUTRAL, __( 'Test non concluant (requête échouée).', 'samaritain-migration-assistant' ) );
		}
		$code = (int) wp_remote_retrieve_response_code( $resp );
		$leak = false;
		if ( 200 === $code ) {
			$data = json_decode( wp_remote_retrieve_body( $resp ), true );
			// Garde-fou 4 : fuite seulement si tableau non vide avec slug/name.
			if ( is_array( $data ) && ! empty( $data ) && isset( $data[0] ) && ( isset( $data[0]['slug'] ) || isset( $data[0]['name'] ) ) ) {
				$leak = true;
			}
		}
		return $this->result(
			'rest_users',
			$leak ? Check_Result::STATUS_FAIL : Check_Result::STATUS_PASS,
			$leak ? __( 'L’API REST expose la liste des utilisateurs.', 'samaritain-migration-assistant' ) : __( 'L’API REST n’expose pas la liste des utilisateurs.', 'samaritain-migration-assistant' ),
			$leak ? __( 'Les noms et identifiants des comptes sont récupérables sans authentification.', 'samaritain-migration-assistant' ) : ''
		);
	}

	/**
	 * Sonde XML-RPC, mise en cache (une seule requête pour 3 checks).
	 *
	 * @return array{enabled:bool, methods:string[]}
	 */
	private function probe_xmlrpc() {
		if ( null !== $this->xmlrpc ) {
			return $this->xmlrpc;
		}
		$this->xmlrpc = array(
			'enabled' => false,
			'methods' => array(),
		);
		$body = '<?xml version="1.0"?><methodCall><methodName>system.listMethods</methodName><params></params></methodCall>';
		$resp = $this->http_post( site_url( 'xmlrpc.php' ), $body );
		if ( is_wp_error( $resp ) ) {
			return $this->xmlrpc;
		}
		$out = wp_remote_retrieve_body( $resp );
		// XML-RPC est actif s'il renvoie une réponse structurée (et non une
		// erreur de type « XML-RPC disabled » ou une page HTML/404).
		$is_response = false !== strpos( $out, '<methodResponse' );
		$is_fault    = false !== strpos( $out, '<fault>' );
		if ( $is_response && ! $is_fault ) {
			$this->xmlrpc['enabled'] = true;
			if ( preg_match_all( '/<string>([^<]+)<\/string>/', $out, $m ) ) {
				$this->xmlrpc['methods'] = $m[1];
			}
		}
		return $this->xmlrpc;
	}

	/**
	 * @return Check_Result
	 */
	private function check_xmlrpc_enabled() {
		$probe = $this->probe_xmlrpc();
		$on    = $probe['enabled'];
		return $this->result(
			'xmlrpc_enabled',
			$on ? Check_Result::STATUS_FAIL : Check_Result::STATUS_PASS,
			$on ? __( 'XML-RPC répond aux requêtes.', 'samaritain-migration-assistant' ) : __( 'XML-RPC ne répond pas / est désactivé.', 'samaritain-migration-assistant' ),
			$on ? __( 'XML-RPC est un point d’entrée classique pour la force brute et les attaques par amplification.', 'samaritain-migration-assistant' ) : ''
		);
	}

	/**
	 * @return Check_Result
	 */
	private function check_xmlrpc_multicall() {
		$probe = $this->probe_xmlrpc();
		if ( ! $probe['enabled'] ) {
			return $this->result( 'xmlrpc_multicall', Check_Result::STATUS_PASS, __( 'XML-RPC désactivé : amplification impossible.', 'samaritain-migration-assistant' ) );
		}
		$on = in_array( 'system.multicall', $probe['methods'], true );
		return $this->result(
			'xmlrpc_multicall',
			$on ? Check_Result::STATUS_FAIL : Check_Result::STATUS_PASS,
			$on ? __( 'system.multicall est disponible.', 'samaritain-migration-assistant' ) : __( 'system.multicall n’est pas disponible.', 'samaritain-migration-assistant' ),
			$on ? __( 'multicall permet de tester des milliers de mots de passe en une seule requête.', 'samaritain-migration-assistant' ) : ''
		);
	}

	/**
	 * @return Check_Result
	 */
	private function check_xmlrpc_pingback() {
		$probe = $this->probe_xmlrpc();
		if ( ! $probe['enabled'] ) {
			return $this->result( 'xmlrpc_pingback', Check_Result::STATUS_PASS, __( 'XML-RPC désactivé : pingback inopérant.', 'samaritain-migration-assistant' ) );
		}
		$on = in_array( 'pingback.ping', $probe['methods'], true );
		return $this->result(
			'xmlrpc_pingback',
			$on ? Check_Result::STATUS_FAIL : Check_Result::STATUS_PASS,
			$on ? __( 'pingback.ping est disponible.', 'samaritain-migration-assistant' ) : __( 'pingback.ping n’est pas disponible.', 'samaritain-migration-assistant' ),
			$on ? __( 'Le pingback permet d’utiliser votre site comme relais d’attaques DDoS / SSRF.', 'samaritain-migration-assistant' ) : ''
		);
	}

	/**
	 * @return Check_Result
	 */
	private function check_login_url() {
		$resp = $this->http_get( site_url( 'wp-login.php' ), array( 'redirection' => 0 ) );
		if ( is_wp_error( $resp ) ) {
			return $this->result( 'login_url', Check_Result::STATUS_NEUTRAL, __( 'Test non concluant (requête échouée).', 'samaritain-migration-assistant' ) );
		}
		$code = (int) wp_remote_retrieve_response_code( $resp );
		$body = wp_remote_retrieve_body( $resp );
		$default = ( 200 === $code ) && ( false !== strpos( $body, 'loginform' ) || false !== strpos( $body, 'user_login' ) );
		return $this->result(
			'login_url',
			$default ? Check_Result::STATUS_FAIL : Check_Result::STATUS_PASS,
			$default ? __( 'La page de connexion par défaut (wp-login.php) est accessible.', 'samaritain-migration-assistant' ) : __( 'La page de connexion par défaut n’est pas exposée telle quelle.', 'samaritain-migration-assistant' ),
			$default ? __( 'Une URL de connexion prévisible concentre les tentatives de force brute automatisées.', 'samaritain-migration-assistant' ) : ''
		);
	}

	/**
	 * @return Check_Result
	 */
	private function check_readme_html() {
		$exposed = $this->file_exposed( home_url( '/readme.html' ), '/wordpress/i' );
		return $this->result(
			'readme_html',
			$exposed ? Check_Result::STATUS_FAIL : Check_Result::STATUS_PASS,
			$exposed ? __( 'readme.html est accessible publiquement.', 'samaritain-migration-assistant' ) : __( 'readme.html n’est pas exposé.', 'samaritain-migration-assistant' ),
			$exposed ? __( 'Ce fichier divulgue la version exacte de WordPress aux scanners de vulnérabilités.', 'samaritain-migration-assistant' ) : ''
		);
	}

	/**
	 * @return Check_Result
	 */
	private function check_license_txt() {
		$exposed = $this->file_exposed( home_url( '/license.txt' ), '/(wordpress|gnu general public license)/i' );
		return $this->result(
			'license_txt',
			$exposed ? Check_Result::STATUS_FAIL : Check_Result::STATUS_PASS,
			$exposed ? __( 'license.txt est accessible publiquement.', 'samaritain-migration-assistant' ) : __( 'license.txt n’est pas exposé.', 'samaritain-migration-assistant' ),
			$exposed ? __( 'Sa présence confirme une installation WordPress standard aux outils de reconnaissance.', 'samaritain-migration-assistant' ) : ''
		);
	}

	/**
	 * @return Check_Result
	 */
	private function check_wp_version() {
		$body    = $this->get_home_body();
		$exposed = ( '' !== $body ) && preg_match( '/<meta[^>]+name=["\']generator["\'][^>]+WordPress\s+[0-9]/i', $body );
		return $this->result(
			'wp_version',
			$exposed ? Check_Result::STATUS_FAIL : Check_Result::STATUS_PASS,
			$exposed ? __( 'La version de WordPress est exposée dans le code source.', 'samaritain-migration-assistant' ) : __( 'La version de WordPress n’est pas exposée dans la balise generator.', 'samaritain-migration-assistant' ),
			$exposed ? __( 'Connaître la version exacte permet de cibler les exploits correspondants.', 'samaritain-migration-assistant' ) : ''
		);
	}

	// ----------------------------------------------- Checks header / fichier.

	/**
	 * @return Check_Result
	 */
	private function check_security_headers() {
		// Garde-fou 2 : derrière un CDN, le résultat n'est pas fiable.
		if ( $this->is_behind_cdn() ) {
			return $this->result( 'security_headers', Check_Result::STATUS_NEUTRAL, __( 'En-têtes non vérifiables depuis le serveur (CDN/WAF détecté). À confirmer depuis l’extérieur.', 'samaritain-migration-assistant' ) );
		}
		$resp = $this->http_get( home_url( '/' ) );
		if ( is_wp_error( $resp ) ) {
			return $this->result( 'security_headers', Check_Result::STATUS_NEUTRAL, __( 'Test non concluant (requête échouée).', 'samaritain-migration-assistant' ) );
		}
		$wanted  = array(
			'x-frame-options'           => 'X-Frame-Options',
			'x-content-type-options'    => 'X-Content-Type-Options',
			'referrer-policy'           => 'Referrer-Policy',
			'permissions-policy'        => 'Permissions-Policy',
			'content-security-policy'   => 'Content-Security-Policy',
			'strict-transport-security' => 'Strict-Transport-Security',
		);
		$missing = array();
		foreach ( $wanted as $key => $name ) {
			if ( '' === (string) wp_remote_retrieve_header( $resp, $key ) ) {
				$missing[] = $name;
			}
		}
		return $this->result(
			'security_headers',
			! empty( $missing ) ? Check_Result::STATUS_FAIL : Check_Result::STATUS_PASS,
			! empty( $missing )
				/* translators: %s = liste d'en-têtes. */
				? sprintf( __( 'En-têtes de sécurité manquants : %s.', 'samaritain-migration-assistant' ), implode( ', ', $missing ) )
				: __( 'Tous les en-têtes de sécurité recommandés sont présents.', 'samaritain-migration-assistant' ),
			! empty( $missing ) ? __( 'Ces en-têtes protègent contre le clickjacking, le sniffing MIME et l’injection de contenu.', 'samaritain-migration-assistant' ) : ''
		);
	}

	/**
	 * @return Check_Result
	 */
	private function check_git_exposed() {
		$exposed = $this->file_exposed( home_url( '/.git/HEAD' ), '/^ref:\s/m' );
		return $this->result(
			'git_exposed',
			$exposed ? Check_Result::STATUS_FAIL : Check_Result::STATUS_PASS,
			$exposed ? __( 'Le dossier .git est accessible publiquement.', 'samaritain-migration-assistant' ) : __( 'Le dossier .git n’est pas exposé.', 'samaritain-migration-assistant' ),
			$exposed ? __( 'Un dépôt .git exposé permet de télécharger l’intégralité du code source et des secrets versionnés.', 'samaritain-migration-assistant' ) : ''
		);
	}

	/**
	 * @return Check_Result
	 */
	private function check_env_exposed() {
		$exposed = $this->file_exposed( home_url( '/.env' ), '/^[A-Z][A-Z0-9_]*=/m' );
		return $this->result(
			'env_exposed',
			$exposed ? Check_Result::STATUS_FAIL : Check_Result::STATUS_PASS,
			$exposed ? __( 'Un fichier .env est accessible publiquement.', 'samaritain-migration-assistant' ) : __( 'Aucun fichier .env exposé.', 'samaritain-migration-assistant' ),
			$exposed ? __( 'Les fichiers .env contiennent typiquement identifiants de base de données et clés d’API.', 'samaritain-migration-assistant' ) : ''
		);
	}

	/**
	 * @return Check_Result
	 */
	private function check_debug_log_exposed() {
		$url     = ( defined( 'WP_CONTENT_URL' ) ? WP_CONTENT_URL : content_url() ) . '/debug.log';
		$exposed = $this->file_exposed( $url, '/PHP (Warning|Notice|Fatal error|Deprecated)|Stack trace/i' );
		return $this->result(
			'debug_log_exposed',
			$exposed ? Check_Result::STATUS_FAIL : Check_Result::STATUS_PASS,
			$exposed ? __( 'Le fichier debug.log est accessible publiquement.', 'samaritain-migration-assistant' ) : __( 'Aucun debug.log exposé.', 'samaritain-migration-assistant' ),
			$exposed ? __( 'Les journaux de debug révèlent chemins serveur, requêtes SQL et erreurs exploitables.', 'samaritain-migration-assistant' ) : ''
		);
	}

	/**
	 * @return Check_Result
	 */
	private function check_config_backup() {
		$candidates = array( 'wp-config.php~', 'wp-config.php.bak', 'wp-config.php.save', 'wp-config.bak', 'wp-config.php.old' );
		foreach ( $candidates as $name ) {
			if ( $this->file_exposed( home_url( '/' . $name ), '/(<\?php|DB_NAME|DB_PASSWORD)/' ) ) {
				return $this->result(
					'config_backup',
					Check_Result::STATUS_FAIL,
					/* translators: %s = nom de fichier. */
					sprintf( __( 'Une sauvegarde de configuration est exposée (%s).', 'samaritain-migration-assistant' ), $name ),
					__( 'Une sauvegarde de wp-config lisible divulgue vos identifiants de base de données en clair.', 'samaritain-migration-assistant' )
				);
			}
		}
		return $this->result( 'config_backup', Check_Result::STATUS_PASS, __( 'Aucune sauvegarde de configuration exposée.', 'samaritain-migration-assistant' ) );
	}

	// ----------------------------------------------------------- Helpers.

	/**
	 * Un fichier est-il réellement exposé ? (garde-fou 1 : signature de contenu.)
	 *
	 * @param string $url     URL à tester.
	 * @param string $pattern Regex de signature attendue dans le corps.
	 * @return bool
	 */
	private function file_exposed( $url, $pattern ) {
		$resp = $this->http_get( $url );
		if ( is_wp_error( $resp ) ) {
			return false;
		}
		if ( 200 !== (int) wp_remote_retrieve_response_code( $resp ) ) {
			return false;
		}
		$body = wp_remote_retrieve_body( $resp );
		// Pas de signature attendue = pas d'alerte (protège du soft-404 en 200).
		return (bool) preg_match( $pattern, $body );
	}

	/**
	 * Détecte un CDN/WAF en façade (garde-fou 2).
	 *
	 * @return bool
	 */
	private function is_behind_cdn() {
		if ( null !== $this->behind_cdn ) {
			return $this->behind_cdn;
		}
		$this->behind_cdn = false;
		$resp = $this->http_get( home_url( '/' ) );
		if ( is_wp_error( $resp ) ) {
			return $this->behind_cdn;
		}
		$server = strtolower( (string) wp_remote_retrieve_header( $resp, 'server' ) );
		$fingerprints = array( 'cf-ray', 'x-sucuri-id', 'x-sucuri-cache', 'x-iinfo', 'x-cdn', 'x-served-by', 'x-akamai-transformed' );
		foreach ( $fingerprints as $h ) {
			if ( '' !== (string) wp_remote_retrieve_header( $resp, $h ) ) {
				$this->behind_cdn = true;
				return $this->behind_cdn;
			}
		}
		foreach ( array( 'cloudflare', 'sucuri', 'incapsula', 'imperva', 'akamai', 'fastly' ) as $needle ) {
			if ( false !== strpos( $server, $needle ) ) {
				$this->behind_cdn = true;
				return $this->behind_cdn;
			}
		}
		return $this->behind_cdn;
	}

	/**
	 * Corps de la page d'accueil, mis en cache.
	 *
	 * @return string
	 */
	private function get_home_body() {
		if ( null !== $this->home_body ) {
			return $this->home_body;
		}
		$this->home_body = '';
		$resp = $this->http_get( home_url( '/' ) );
		if ( ! is_wp_error( $resp ) ) {
			$this->home_body = (string) wp_remote_retrieve_body( $resp );
		}
		return $this->home_body;
	}

	/**
	 * Requête GET avec réglages prudents.
	 *
	 * @param string              $url  URL.
	 * @param array<string,mixed> $args Surcharges.
	 * @return array|\WP_Error
	 */
	private function http_get( $url, array $args = array() ) {
		return wp_remote_get( $url, $this->http_args( $args ) );
	}

	/**
	 * Requête POST.
	 *
	 * @param string $url  URL.
	 * @param string $body Corps brut.
	 * @return array|\WP_Error
	 */
	private function http_post( $url, $body ) {
		$args = $this->http_args(
			array(
				'body'    => $body,
				'headers' => array( 'Content-Type' => 'text/xml' ),
			)
		);
		return wp_remote_post( $url, $args );
	}

	/**
	 * Arguments HTTP par défaut.
	 *
	 * @param array<string,mixed> $args Surcharges.
	 * @return array<string,mixed>
	 */
	private function http_args( array $args ) {
		$defaults = array(
			'timeout'     => 5,
			'redirection' => 0,
			'sslverify'   => true,
			'user-agent'  => 'Samaritain-Security-Check/' . SAMA_MA_VERSION . ' (+https://samaritain-security.com)',
			'headers'     => array( 'Accept' => '*/*' ),
		);
		return array_merge( $defaults, $args );
	}

	/**
	 * Construit un Check_Result à partir des méta de définition + du runtime.
	 *
	 * @param string $id      Identifiant.
	 * @param string $status  Statut.
	 * @param string $message Constat.
	 * @param string $impact  Impact (optionnel).
	 * @return Check_Result
	 */
	private function result( $id, $status, $message, $impact = '' ) {
		$def = $this->definitions()[ $id ];
		return new Check_Result(
			array(
				'id'                 => $id,
				'label'              => $def['label'],
				'category'           => $def['category'],
				'tier'               => $def['tier'],
				'severity'           => $def['severity'],
				'status'             => $status,
				'message'            => $message,
				'impact'             => $impact,
				'samaritain_feature' => $def['feature'],
			)
		);
	}
}
