<?php
/**
 * Vue : résultats détaillés de l'audit de sécurité.
 *
 * Rendu côté serveur depuis l'option `sama_ma_last_scan`. Le JS orchestre le
 * scan par lots (progression) puis recharge la page.
 *
 * @package Samaritain\MigrationAssistant
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

$scan    = get_option( 'sama_ma_last_scan', array() );
$results = isset( $scan['results'] ) ? (array) $scan['results'] : array();
$score   = isset( $scan['score'] ) ? (array) $scan['score'] : array();
$has_run = ! empty( $results );

$sev_order = array(
	'high'   => 0,
	'medium' => 1,
	'low'    => 2,
);
$sev_label = array(
	'high'   => __( 'Haute', 'samaritain-migration-assistant' ),
	'medium' => __( 'Moyenne', 'samaritain-migration-assistant' ),
	'low'    => __( 'Faible', 'samaritain-migration-assistant' ),
);

$fails    = array();
$neutrals = array();
$passes   = array();
foreach ( $results as $r ) {
	$status = isset( $r['status'] ) ? $r['status'] : '';
	if ( 'fail' === $status ) {
		$fails[] = $r;
	} elseif ( 'neutral' === $status ) {
		$neutrals[] = $r;
	} else {
		$passes[] = $r;
	}
}
usort(
	$fails,
	function ( $a, $b ) use ( $sev_order ) {
		$pa = isset( $sev_order[ $a['severity'] ] ) ? $sev_order[ $a['severity'] ] : 9;
		$pb = isset( $sev_order[ $b['severity'] ] ) ? $sev_order[ $b['severity'] ] : 9;
		return $pa <=> $pb;
	}
);

$score_val = isset( $score['out_of_10'] ) ? (float) $score['out_of_10'] : null;
if ( null === $score_val ) {
	$gauge_class = '';
} elseif ( $score_val >= 8 ) {
	$gauge_class = 'is-good';
} elseif ( $score_val >= 6 ) {
	$gauge_class = 'is-warn';
} else {
	$gauge_class = 'is-bad';
}
?>
<div class="wrap sama-ma">
	<h1><?php esc_html_e( 'Audit de sécurité', 'samaritain-migration-assistant' ); ?></h1>

	<p class="sama-ma__lead">
		<?php esc_html_e( 'Analyse de la configuration de sécurité de votre site WordPress. Toutes les vérifications sont conçues pour ne jamais produire de faux positif.', 'samaritain-migration-assistant' ); ?>
	</p>

	<p>
		<button type="button" class="button button-primary button-hero" id="sama-ma-scan">
			<?php echo $has_run ? esc_html__( 'Relancer l’analyse', 'samaritain-migration-assistant' ) : esc_html__( 'Lancer l’analyse', 'samaritain-migration-assistant' ); ?>
		</button>
		<?php if ( $has_run && isset( $scan['time'] ) ) : ?>
			<span class="sama-ma__meta">
				<?php
				/* translators: %s = date/heure du dernier scan. */
				printf( esc_html__( 'Dernière analyse : %s', 'samaritain-migration-assistant' ), esc_html( wp_date( 'd/m/Y H:i', (int) $scan['time'] ) ) );
				?>
			</span>
		<?php endif; ?>
	</p>

	<div class="sama-ma__progress" id="sama-ma-progress" hidden>
		<div class="sama-ma__progress-bar"><span id="sama-ma-progress-fill"></span></div>
		<p class="sama-ma__progress-label" id="sama-ma-progress-label"></p>
	</div>

	<?php if ( ! $has_run ) : ?>
		<div class="sama-ma__placeholder">
			<?php esc_html_e( 'Lancez l’analyse pour obtenir votre score de sécurité et la liste des problèmes détectés.', 'samaritain-migration-assistant' ); ?>
		</div>
	<?php else : ?>

		<div class="sama-ma__score-row">
			<div class="sama-ma__gauge <?php echo esc_attr( $gauge_class ); ?>">
				<div class="sama-ma__gauge-num"><?php echo esc_html( number_format_i18n( $score_val, 1 ) ); ?><span>/10</span></div>
				<div class="sama-ma__gauge-letter"><?php echo esc_html( isset( $score['letter'] ) ? $score['letter'] : '' ); ?></div>
			</div>
			<div class="sama-ma__score-summary">
				<?php
				$c = isset( $score['counts'] ) ? $score['counts'] : array(
					'high'   => 0,
					'medium' => 0,
					'low'    => 0,
				);
				?>
				<p class="sama-ma__score-title">
					<?php
					$nb = count( $fails );
					/* translators: %d = nombre de problèmes. */
					echo esc_html( sprintf( _n( '%d problème détecté', '%d problèmes détectés', $nb, 'samaritain-migration-assistant' ), $nb ) );
					?>
				</p>
				<ul class="sama-ma__score-counts">
					<li><span class="sama-ma__dot is-high"></span><?php echo esc_html( sprintf( '%d %s', (int) $c['high'], $sev_label['high'] ) ); ?></li>
					<li><span class="sama-ma__dot is-medium"></span><?php echo esc_html( sprintf( '%d %s', (int) $c['medium'], $sev_label['medium'] ) ); ?></li>
					<li><span class="sama-ma__dot is-low"></span><?php echo esc_html( sprintf( '%d %s', (int) $c['low'], $sev_label['low'] ) ); ?></li>
				</ul>
			</div>
		</div>

		<?php if ( ! empty( $fails ) ) : ?>
			<h2><?php esc_html_e( 'Problèmes détectés', 'samaritain-migration-assistant' ); ?></h2>
			<div class="sama-ma__issues">
				<?php foreach ( $fails as $r ) : ?>
					<div class="sama-ma__issue sev-<?php echo esc_attr( $r['severity'] ); ?>">
						<div class="sama-ma__issue-head">
							<span class="sama-ma__badge sev-<?php echo esc_attr( $r['severity'] ); ?>"><?php echo esc_html( isset( $sev_label[ $r['severity'] ] ) ? $sev_label[ $r['severity'] ] : '' ); ?></span>
							<span class="sama-ma__issue-title"><?php echo esc_html( $r['label'] ); ?></span>
						</div>
						<p class="sama-ma__issue-msg"><?php echo esc_html( $r['message'] ); ?></p>
						<?php if ( ! empty( $r['impact'] ) ) : ?>
							<p class="sama-ma__issue-impact"><?php echo esc_html( $r['impact'] ); ?></p>
						<?php endif; ?>
						<?php if ( ! empty( $r['samaritain_feature'] ) ) : ?>
							<p class="sama-ma__issue-fix">
								<span class="dashicons dashicons-shield-alt"></span>
								<strong><?php esc_html_e( 'Corrigé par Samaritain Security :', 'samaritain-migration-assistant' ); ?></strong>
								<?php echo esc_html( $r['samaritain_feature'] ); ?>
							</p>
						<?php endif; ?>
					</div>
				<?php endforeach; ?>
			</div>

			<div class="sama-ma__cta">
				<p>
					<?php
					$nb = count( $fails );
					/* translators: %d = nombre de problèmes. */
					echo esc_html( sprintf( _n( 'Samaritain Security corrige ce problème automatiquement.', 'Samaritain Security corrige ces %d problèmes automatiquement, sans configuration.', $nb, 'samaritain-migration-assistant' ), $nb ) );
					?>
				</p>
				<a class="button button-primary" href="https://samaritain-security.com/" target="_blank" rel="noopener noreferrer">
					<?php esc_html_e( 'Obtenir une licence', 'samaritain-migration-assistant' ); ?>
				</a>
			</div>
		<?php endif; ?>

		<?php if ( ! empty( $neutrals ) ) : ?>
			<h2><?php esc_html_e( 'À confirmer', 'samaritain-migration-assistant' ); ?></h2>
			<div class="sama-ma__issues">
				<?php foreach ( $neutrals as $r ) : ?>
					<div class="sama-ma__issue sev-neutral">
						<div class="sama-ma__issue-head">
							<span class="sama-ma__badge sev-neutral"><?php esc_html_e( 'Info', 'samaritain-migration-assistant' ); ?></span>
							<span class="sama-ma__issue-title"><?php echo esc_html( $r['label'] ); ?></span>
						</div>
						<p class="sama-ma__issue-msg"><?php echo esc_html( $r['message'] ); ?></p>
					</div>
				<?php endforeach; ?>
			</div>
		<?php endif; ?>

		<?php if ( ! empty( $passes ) ) : ?>
			<details class="sama-ma__passes">
				<summary>
					<?php
					/* translators: %d = nombre de vérifications conformes. */
					echo esc_html( sprintf( _n( '%d vérification conforme', '%d vérifications conformes', count( $passes ), 'samaritain-migration-assistant' ), count( $passes ) ) );
					?>
				</summary>
				<ul>
					<?php foreach ( $passes as $r ) : ?>
						<li><span class="dashicons dashicons-yes"></span><?php echo esc_html( $r['label'] ); ?></li>
					<?php endforeach; ?>
				</ul>
			</details>
		<?php endif; ?>

	<?php endif; ?>
</div>
