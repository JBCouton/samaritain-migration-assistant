<?php
/**
 * Cœur du plugin : singleton qui orchestre le chargement des modules.
 *
 * @package Samaritain\MigrationAssistant
 */

namespace Samaritain\MigrationAssistant;

use Samaritain\MigrationAssistant\Admin\Admin;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Classe Plugin.
 */
final class Plugin {

	/**
	 * Instance unique.
	 *
	 * @var Plugin|null
	 */
	private static $instance = null;

	/**
	 * Couche admin.
	 *
	 * @var Admin|null
	 */
	private $admin = null;

	/**
	 * Récupère (et initialise au premier appel) l'instance unique.
	 *
	 * @return Plugin
	 */
	public static function instance() {
		if ( null === self::$instance ) {
			self::$instance = new self();
			self::$instance->boot();
		}
		return self::$instance;
	}

	/**
	 * Constructeur privé (singleton).
	 */
	private function __construct() {}

	/**
	 * Démarre les modules.
	 *
	 * @return void
	 */
	private function boot() {
		load_plugin_textdomain(
			'samaritain-migration-assistant',
			false,
			dirname( SAMA_MA_BASENAME ) . '/languages'
		);

		if ( is_admin() ) {
			$this->admin = new Admin();
			$this->admin->init();

			( new Ajax() )->init();
		}
	}

	/**
	 * Accès à la couche admin.
	 *
	 * @return Admin|null
	 */
	public function admin() {
		return $this->admin;
	}

	/**
	 * Hook d'activation : exigences minimales + valeurs par défaut.
	 *
	 * @return void
	 */
	public static function on_activate() {
		// Garde-fous de compatibilité (double sécurité avec les en-têtes).
		if ( version_compare( PHP_VERSION, '7.4', '<' ) ) {
			deactivate_plugins( SAMA_MA_BASENAME );
			wp_die(
				esc_html__( 'Samaritain Migration Assistant nécessite PHP 7.4 ou supérieur.', 'samaritain-migration-assistant' ),
				esc_html__( 'Activation impossible', 'samaritain-migration-assistant' ),
				array( 'back_link' => true )
			);
		}

		if ( version_compare( get_bloginfo( 'version' ), '6.0', '<' ) ) {
			deactivate_plugins( SAMA_MA_BASENAME );
			wp_die(
				esc_html__( 'Samaritain Migration Assistant nécessite WordPress 6.0 ou supérieur.', 'samaritain-migration-assistant' ),
				esc_html__( 'Activation impossible', 'samaritain-migration-assistant' ),
				array( 'back_link' => true )
			);
		}

		// Marqueur de première installation (pour un futur écran d'accueil).
		if ( false === get_option( 'sama_ma_installed_at', false ) ) {
			add_option( 'sama_ma_installed_at', time() );
		}
	}

	/**
	 * Hook de désactivation.
	 *
	 * @return void
	 */
	public static function on_deactivate() {
		// Rien de destructif : on conserve les options et le dernier scan.
		// Le nettoyage éventuel se fera dans uninstall.php.
	}
}
