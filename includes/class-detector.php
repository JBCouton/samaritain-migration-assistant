<?php
/**
 * Détecteur du plugin de sécurité en place.
 *
 * Détection DÉTERMINISTE (zéro faux positif) : on s'appuie sur la liste des
 * extensions installées/actives de WordPress, repérées par leur slug de dossier
 * (identifiant WordPress.org, stable). Aucune heuristique hasardeuse.
 *
 * @package Samaritain\MigrationAssistant
 */

namespace Samaritain\MigrationAssistant;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Classe Detector.
 */
class Detector {

	const STATUS_ACTIVE   = 'active';   // Installé et actif.
	const STATUS_INACTIVE = 'inactive'; // Installé mais inactif.
	const STATUS_ABSENT   = 'absent';   // Non installé.

	const TIER_1 = 1;
	const TIER_2 = 2;

	/**
	 * Cache du résultat de détection.
	 *
	 * @var array|null
	 */
	private $cache = null;

	/**
	 * Registre des plugins de sécurité connus.
	 *
	 * `slug` = dossier de l'extension (clé de détection). `option_hint` /
	 * `table_hint` servent au Module B (lecture de config), pas à la détection.
	 *
	 * @return array<string,array<string,mixed>>
	 */
	public function known_plugins() {
		return array(
			// --- Tier 1 ---
			'wordfence'   => array(
				'slug'        => 'wordfence',
				'name'        => 'Wordfence Security',
				'tier'        => self::TIER_1,
				'main_file'   => 'wordfence/wordfence.php',
				'option_hint' => array(),       // Wordfence : surtout table dédiée.
				'table_hint'  => 'wfConfig',
			),
			'aios'        => array(
				'slug'        => 'all-in-one-wp-security-and-firewall',
				'name'        => 'All-In-One Security (AIOS)',
				'tier'        => self::TIER_1,
				'main_file'   => 'all-in-one-wp-security-and-firewall/wp-security.php',
				'option_hint' => array( 'aio_wp_security_configs' ),
				'table_hint'  => '',
			),
			'solid'       => array(
				'slug'        => 'better-wp-security',
				'name'        => 'Solid Security (ex-iThemes)',
				'tier'        => self::TIER_1,
				'main_file'   => 'better-wp-security/better-wp-security.php',
				'option_hint' => array( 'itsec-storage', 'itsec_active_modules' ),
				'table_hint'  => '',
			),
			'kadence'     => array(
				'slug'        => 'kadence-security',
				'name'        => 'Kadence Security',
				'tier'        => self::TIER_1,
				'main_file'   => 'kadence-security/kadence-security.php',
				'option_hint' => array(),
				'table_hint'  => '',
			),
			'sucuri'      => array(
				'slug'        => 'sucuri-scanner',
				'name'        => 'Sucuri Security',
				'tier'        => self::TIER_1,
				'main_file'   => 'sucuri-scanner/sucuri.php',
				'option_hint' => array(),       // Sucuri : stockage fichier + options sucuri_*.
				'table_hint'  => '',
			),
			'secupress'   => array(
				'slug'        => 'secupress',
				'name'        => 'SecuPress',
				'tier'        => self::TIER_1,
				'main_file'   => 'secupress/secupress.php',
				'option_hint' => array( 'secupress_active_plugins' ),
				'table_hint'  => '',
			),
			'secupress_pro' => array(
				'slug'        => 'secupress-pro',
				'name'        => 'SecuPress Pro',
				'tier'        => self::TIER_1,
				'main_file'   => 'secupress-pro/secupress-pro.php',
				'option_hint' => array( 'secupress_active_plugins' ),
				'table_hint'  => '',
			),

			// --- Tier 2 ---
			'wpcerber'    => array(
				'slug'        => 'wp-cerber',
				'name'        => 'WP Cerber Security',
				'tier'        => self::TIER_2,
				'main_file'   => 'wp-cerber/wp-cerber.php',
				'option_hint' => array( 'cerber-main' ),
				'table_hint'  => '',
			),
			'shield'      => array(
				'slug'        => 'wp-simple-firewall',
				'name'        => 'Shield Security',
				'tier'        => self::TIER_2,
				'main_file'   => 'wp-simple-firewall/icwp-wpsf.php',
				'option_hint' => array(),
				'table_hint'  => '',
			),
			'malcare'     => array(
				'slug'        => 'malcare-security',
				'name'        => 'MalCare Security',
				'tier'        => self::TIER_2,
				'main_file'   => 'malcare-security/malcare.php',
				'option_hint' => array(),
				'table_hint'  => '',
			),
			'bulletproof' => array(
				'slug'        => 'bulletproof-security',
				'name'        => 'BulletProof Security',
				'tier'        => self::TIER_2,
				'main_file'   => 'bulletproof-security/bulletproof-security.php',
				'option_hint' => array(),
				'table_hint'  => '',
			),
		);
	}

	/**
	 * Détecte tous les plugins de sécurité connus présents sur le site.
	 *
	 * @return array<string,array<string,mixed>> id => { name, slug, tier,
	 *         status, version, plugin_file }. Triés : actifs d'abord.
	 */
	public function detect() {
		if ( null !== $this->cache ) {
			return $this->cache;
		}

		$installed = $this->installed_plugins();
		$active    = $this->active_plugin_files();

		$found = array();
		foreach ( $this->known_plugins() as $id => $def ) {
			$slug   = $def['slug'];
			$file   = $this->match_installed_file( $slug, $installed );
			$status = self::STATUS_ABSENT;
			$version = '';

			if ( null !== $file ) {
				$status  = in_array( $file, $active, true ) ? self::STATUS_ACTIVE : self::STATUS_INACTIVE;
				$version = isset( $installed[ $file ]['Version'] ) ? (string) $installed[ $file ]['Version'] : '';
			}

			if ( self::STATUS_ABSENT === $status ) {
				continue;
			}

			$found[ $id ] = array(
				'id'          => $id,
				'name'        => $def['name'],
				'slug'        => $slug,
				'tier'        => $def['tier'],
				'status'      => $status,
				'version'     => $version,
				'plugin_file' => $file,
			);
		}

		uasort(
			$found,
			function ( $a, $b ) {
				// Actifs d'abord, puis Tier 1 avant Tier 2.
				$as = self::STATUS_ACTIVE === $a['status'] ? 0 : 1;
				$bs = self::STATUS_ACTIVE === $b['status'] ? 0 : 1;
				if ( $as !== $bs ) {
					return $as <=> $bs;
				}
				return $a['tier'] <=> $b['tier'];
			}
		);

		$this->cache = $found;
		return $found;
	}

	/**
	 * Plugin de sécurité « en place » = premier concurrent actif détecté.
	 *
	 * @return array<string,mixed>|null
	 */
	public function get_primary() {
		foreach ( $this->detect() as $plugin ) {
			if ( self::STATUS_ACTIVE === $plugin['status'] ) {
				return $plugin;
			}
		}
		return null;
	}

	/**
	 * Y a-t-il au moins un plugin de sécurité concurrent détecté ?
	 *
	 * @return bool
	 */
	public function has_any() {
		return ! empty( $this->detect() );
	}

	// ----------------------------------------------------------- Helpers.

	/**
	 * Liste des extensions installées (chemin => en-têtes).
	 *
	 * @return array<string,array<string,mixed>>
	 */
	private function installed_plugins() {
		if ( ! function_exists( 'get_plugins' ) ) {
			require_once ABSPATH . 'wp-admin/includes/plugin.php';
		}
		return get_plugins();
	}

	/**
	 * Chemins des extensions actives (site + réseau).
	 *
	 * @return string[]
	 */
	private function active_plugin_files() {
		$active = (array) get_option( 'active_plugins', array() );
		if ( is_multisite() ) {
			$network = (array) get_site_option( 'active_sitewide_plugins', array() );
			$active  = array_merge( $active, array_keys( $network ) );
		}
		return array_values( array_unique( $active ) );
	}

	/**
	 * Trouve le fichier d'extension installé correspondant à un slug de dossier.
	 *
	 * @param string                            $slug      Slug de dossier.
	 * @param array<string,array<string,mixed>> $installed Extensions installées.
	 * @return string|null Chemin du fichier principal, ou null.
	 */
	private function match_installed_file( $slug, array $installed ) {
		$prefix = $slug . '/';
		foreach ( array_keys( $installed ) as $file ) {
			if ( 0 === strpos( $file, $prefix ) ) {
				return $file;
			}
		}
		return null;
	}
}
