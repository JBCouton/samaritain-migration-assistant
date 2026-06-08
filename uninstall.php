<?php
/**
 * Désinstallation : nettoyage des options propres au plugin.
 *
 * Déclenché uniquement lors de la suppression depuis l'écran Extensions.
 * Ne touche à RIEN d'autre (jamais aux extensions tierces).
 *
 * @package Samaritain\MigrationAssistant
 */

if ( ! defined( 'WP_UNINSTALL_PLUGIN' ) ) {
	exit;
}

$sama_ma_options = array(
	'sama_ma_installed_at',
	'sama_ma_last_scan',
);

foreach ( $sama_ma_options as $sama_ma_option ) {
	delete_option( $sama_ma_option );
}
