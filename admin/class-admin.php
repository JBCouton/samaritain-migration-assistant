<?php
/**
 * Couche d'administration : menus, assets, points d'entrée AJAX.
 *
 * @package Samaritain\MigrationAssistant
 */

namespace Samaritain\MigrationAssistant\Admin;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Classe Admin.
 */
class Admin {

	/**
	 * Slug de la page de menu principale.
	 */
	const MENU_SLUG = 'samaritain-migration';

	/**
	 * Capability requise pour tout l'outil.
	 */
	const CAPABILITY = 'manage_options';

	/**
	 * Suffixes des hooks de page (pour cibler le chargement des assets).
	 *
	 * @var array<string,string>
	 */
	private $page_hooks = array();

	/**
	 * Enregistre les hooks WordPress.
	 *
	 * @return void
	 */
	public function init() {
		add_action( 'admin_menu', array( $this, 'register_menus' ) );
		add_action( 'admin_enqueue_scripts', array( $this, 'enqueue_assets' ) );
		add_filter(
			'plugin_action_links_' . SAMA_MA_BASENAME,
			array( $this, 'action_links' )
		);
	}

	/**
	 * Enregistre le menu et les sous-menus.
	 *
	 * @return void
	 */
	public function register_menus() {
		$this->page_hooks['dashboard'] = add_menu_page(
			__( 'Samaritain Assistant', 'samaritain-migration-assistant' ),
			__( 'Samaritain Assistant', 'samaritain-migration-assistant' ),
			self::CAPABILITY,
			self::MENU_SLUG,
			array( $this, 'render_dashboard' ),
			'dashicons-shield-alt',
			81
		);

		$this->page_hooks['dashboard'] = add_submenu_page(
			self::MENU_SLUG,
			__( 'Tableau de bord', 'samaritain-migration-assistant' ),
			__( 'Tableau de bord', 'samaritain-migration-assistant' ),
			self::CAPABILITY,
			self::MENU_SLUG,
			array( $this, 'render_dashboard' )
		);

		$this->page_hooks['security'] = add_submenu_page(
			self::MENU_SLUG,
			__( 'Audit de sécurité', 'samaritain-migration-assistant' ),
			__( 'Audit de sécurité', 'samaritain-migration-assistant' ),
			self::CAPABILITY,
			self::MENU_SLUG . '-security',
			array( $this, 'render_security_check' )
		);

		$this->page_hooks['migration'] = add_submenu_page(
			self::MENU_SLUG,
			__( 'Migration', 'samaritain-migration-assistant' ),
			__( 'Migration', 'samaritain-migration-assistant' ),
			self::CAPABILITY,
			self::MENU_SLUG . '-migration',
			array( $this, 'render_migration' )
		);
	}

	/**
	 * Charge CSS/JS uniquement sur les pages du plugin.
	 *
	 * @param string $hook_suffix Hook de la page courante.
	 * @return void
	 */
	public function enqueue_assets( $hook_suffix ) {
		if ( ! in_array( $hook_suffix, $this->page_hooks, true ) ) {
			return;
		}

		wp_enqueue_style(
			'sama-ma-admin',
			SAMA_MA_URL . 'assets/css/admin.css',
			array(),
			SAMA_MA_VERSION
		);

		wp_enqueue_script(
			'sama-ma-admin',
			SAMA_MA_URL . 'assets/js/admin.js',
			array( 'wp-i18n' ),
			SAMA_MA_VERSION,
			true
		);

		$checker = new \Samaritain\MigrationAssistant\Security_Check();

		wp_localize_script(
			'sama-ma-admin',
			'samaMA',
			array(
				'ajaxUrl'   => admin_url( 'admin-ajax.php' ),
				'nonce'     => wp_create_nonce( 'sama_ma_ajax' ),
				'checkIds'  => $checker->get_check_ids(),
				'batchSize' => 4,
				'i18n'      => array(
					'scanning'  => __( 'Analyse en cours…', 'samaritain-migration-assistant' ),
					'done'      => __( 'Analyse terminée', 'samaritain-migration-assistant' ),
					'error'     => __( 'Une erreur est survenue pendant l’analyse.', 'samaritain-migration-assistant' ),
					'high'      => __( 'Criticité haute', 'samaritain-migration-assistant' ),
					'medium'    => __( 'Criticité moyenne', 'samaritain-migration-assistant' ),
					'low'       => __( 'Criticité faible', 'samaritain-migration-assistant' ),
					'neutral'   => __( 'Non vérifiable', 'samaritain-migration-assistant' ),
					'pass'      => __( 'Conforme', 'samaritain-migration-assistant' ),
					'fixWith'   => __( 'Corrigé par Samaritain Security :', 'samaritain-migration-assistant' ),
					'noIssues'  => __( 'Aucun problème détecté. Excellent !', 'samaritain-migration-assistant' ),
				),
			)
		);
	}

	/**
	 * Lien « Audit » dans la liste des extensions.
	 *
	 * @param array<string,string> $links Liens existants.
	 * @return array<string,string>
	 */
	public function action_links( $links ) {
		$url      = admin_url( 'admin.php?page=' . self::MENU_SLUG . '-security' );
		$audit    = '<a href="' . esc_url( $url ) . '">' . esc_html__( 'Audit de sécurité', 'samaritain-migration-assistant' ) . '</a>';
		array_unshift( $links, $audit );
		return $links;
	}

	/**
	 * Garde commune aux rendus de page.
	 *
	 * @return void
	 */
	private function guard() {
		if ( ! current_user_can( self::CAPABILITY ) ) {
			wp_die( esc_html__( 'Accès refusé.', 'samaritain-migration-assistant' ) );
		}
	}

	/**
	 * Rendu : tableau de bord.
	 *
	 * @return void
	 */
	public function render_dashboard() {
		$this->guard();
		require SAMA_MA_DIR . 'admin/views/page-dashboard.php';
	}

	/**
	 * Rendu : audit de sécurité.
	 *
	 * @return void
	 */
	public function render_security_check() {
		$this->guard();
		require SAMA_MA_DIR . 'admin/views/page-security-check.php';
	}

	/**
	 * Rendu : migration.
	 *
	 * @return void
	 */
	public function render_migration() {
		$this->guard();
		require SAMA_MA_DIR . 'admin/views/page-migration.php';
	}
}
