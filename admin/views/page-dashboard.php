<?php
/**
 * Vue : tableau de bord (score + résumé). Placeholder — Étape 3.
 *
 * @package Samaritain\MigrationAssistant
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}
?>
<div class="wrap sama-ma">
	<h1><?php esc_html_e( 'Samaritain — Tableau de bord', 'samaritain-migration-assistant' ); ?></h1>
	<p class="sama-ma__lead">
		<?php esc_html_e( 'Auditez la sécurité de votre site, puis migrez vos réglages vers Samaritain Security.', 'samaritain-migration-assistant' ); ?>
	</p>
	<div class="sama-ma__placeholder">
		<?php esc_html_e( 'Le score de sécurité et le résumé s’afficheront ici (Étape 3).', 'samaritain-migration-assistant' ); ?>
	</div>
</div>
