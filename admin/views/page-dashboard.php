<?php
/**
 * Vue : tableau de bord (score + résumé + accès rapides).
 *
 * @package Samaritain\MigrationAssistant
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

$scan      = get_option( 'sama_ma_last_scan', array() );
$score     = isset( $scan['score'] ) ? (array) $scan['score'] : array();
$has_run   = ! empty( $score );
$score_val = isset( $score['out_of_10'] ) ? (float) $score['out_of_10'] : null;
$fails     = isset( $score['fails'] ) ? (int) $score['fails'] : 0;

if ( null === $score_val ) {
	$gauge_class = '';
} elseif ( $score_val >= 8 ) {
	$gauge_class = 'is-good';
} elseif ( $score_val >= 6 ) {
	$gauge_class = 'is-warn';
} else {
	$gauge_class = 'is-bad';
}

$security_url  = admin_url( 'admin.php?page=samaritain-migration-security' );
$migration_url = admin_url( 'admin.php?page=samaritain-migration-migration' );
?>
<div class="wrap sama-ma">
	<h1><?php esc_html_e( 'Samaritain — Tableau de bord', 'samaritain-migration-assistant' ); ?></h1>
	<p class="sama-ma__lead">
		<?php esc_html_e( 'Auditez la sécurité de votre site, puis migrez vos réglages vers Samaritain Security.', 'samaritain-migration-assistant' ); ?>
	</p>

	<div class="sama-ma__cards">
		<div class="sama-ma__card">
			<h2><?php esc_html_e( 'Audit de sécurité', 'samaritain-migration-assistant' ); ?></h2>
			<?php if ( $has_run ) : ?>
				<div class="sama-ma__gauge <?php echo esc_attr( $gauge_class ); ?>">
					<div class="sama-ma__gauge-num"><?php echo esc_html( number_format_i18n( $score_val, 1 ) ); ?><span>/10</span></div>
					<div class="sama-ma__gauge-letter"><?php echo esc_html( isset( $score['letter'] ) ? $score['letter'] : '' ); ?></div>
				</div>
				<p>
					<?php
					/* translators: %d = nombre de problèmes. */
					echo esc_html( sprintf( _n( '%d problème détecté.', '%d problèmes détectés.', $fails, 'samaritain-migration-assistant' ), $fails ) );
					?>
				</p>
				<a class="button" href="<?php echo esc_url( $security_url ); ?>"><?php esc_html_e( 'Voir le détail', 'samaritain-migration-assistant' ); ?></a>
			<?php else : ?>
				<p><?php esc_html_e( 'Aucune analyse n’a encore été effectuée.', 'samaritain-migration-assistant' ); ?></p>
				<a class="button button-primary" href="<?php echo esc_url( $security_url ); ?>"><?php esc_html_e( 'Lancer une analyse', 'samaritain-migration-assistant' ); ?></a>
			<?php endif; ?>
		</div>

		<div class="sama-ma__card">
			<h2><?php esc_html_e( 'Migration', 'samaritain-migration-assistant' ); ?></h2>
			<p><?php esc_html_e( 'Détectez votre extension de sécurité actuelle et prévisualisez ce qui peut être migré vers Samaritain Security.', 'samaritain-migration-assistant' ); ?></p>
			<a class="button" href="<?php echo esc_url( $migration_url ); ?>"><?php esc_html_e( 'Ouvrir l’assistant', 'samaritain-migration-assistant' ); ?></a>
		</div>
	</div>
</div>
