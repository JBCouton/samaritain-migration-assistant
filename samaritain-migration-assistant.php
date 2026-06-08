<?php
/**
 * Plugin Name:       Samaritain Migration Assistant & Security Check
 * Plugin URI:        https://samaritain-security.com/
 * Description:       Audit de sécurité gratuit de votre site WordPress et assistant de migration vers Samaritain Security depuis votre extension de sécurité actuelle. Ce plugin envoie des statistiques d'usage anonymes et agrégées à Samaritain Security pour améliorer le produit. Aucune donnée personnelle ni information relative à votre site n'est transmise.
 * Version:           0.1.0
 * Requires at least: 6.0
 * Requires PHP:      7.4
 * Author:            Samaritain
 * Author URI:        https://samaritain-security.com/
 * License:           GPL-2.0-or-later
 * License URI:       https://www.gnu.org/licenses/gpl-2.0.html
 * Text Domain:       samaritain-migration-assistant
 * Domain Path:       /languages
 *
 * @package Samaritain\MigrationAssistant
 */

namespace Samaritain\MigrationAssistant;

// Pas d'accès direct.
if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

// --- Constantes ------------------------------------------------------------

define( 'SAMA_MA_VERSION', '0.1.0' );
define( 'SAMA_MA_FILE', __FILE__ );
define( 'SAMA_MA_DIR', plugin_dir_path( __FILE__ ) );
define( 'SAMA_MA_URL', plugin_dir_url( __FILE__ ) );
define( 'SAMA_MA_BASENAME', plugin_basename( __FILE__ ) );

// --- Autoloader ------------------------------------------------------------

/**
 * Autoloader maison : mappe les classes du namespace du plugin vers les
 * fichiers `class-*.php` du dossier, selon la convention WordPress.
 *
 * Exemple : Samaritain\MigrationAssistant\Security_Check
 *           -> includes/class-security-check.php
 *           Samaritain\MigrationAssistant\Mappers\Wordfence
 *           -> includes/mappers/class-mapper-wordfence.php
 *           Samaritain\MigrationAssistant\Admin\Admin
 *           -> admin/class-admin.php
 */
spl_autoload_register(
	function ( $class ) {
		$prefix = __NAMESPACE__ . '\\';
		if ( 0 !== strpos( $class, $prefix ) ) {
			return;
		}

		// Partie relative après le namespace racine du plugin.
		$relative = substr( $class, strlen( $prefix ) );
		$parts    = explode( '\\', $relative );
		$class_nm = array_pop( $parts );

		// Sous-dossier : Admin\* -> admin/, Mappers\* -> includes/mappers/,
		// sinon -> includes/.
		$subdir = strtolower( implode( '/', $parts ) );

		// Nom de fichier kebab-case.
		$file_base = strtolower( str_replace( '_', '-', $class_nm ) );

		if ( 'admin' === $subdir ) {
			$path = SAMA_MA_DIR . 'admin/class-' . $file_base . '.php';
		} elseif ( 'mappers' === $subdir ) {
			$path = SAMA_MA_DIR . 'includes/mappers/class-mapper-' . $file_base . '.php';
		} else {
			$path = SAMA_MA_DIR . 'includes/class-' . $file_base . '.php';
		}

		if ( is_readable( $path ) ) {
			require $path;
		}
	}
);

// --- Hooks d'activation / désactivation ------------------------------------

register_activation_hook( __FILE__, array( Plugin::class, 'on_activate' ) );
register_deactivation_hook( __FILE__, array( Plugin::class, 'on_deactivate' ) );

// --- Bootstrap -------------------------------------------------------------

add_action( 'plugins_loaded', array( Plugin::class, 'instance' ) );
