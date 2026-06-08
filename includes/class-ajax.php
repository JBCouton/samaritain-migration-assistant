<?php
/**
 * Points d'entrée AJAX du scan de sécurité (exécution par lots).
 *
 * Le score est recalculé côté serveur à partir des résultats persistés en
 * transient : le client ne fait qu'orchestrer la progression, jamais le score.
 *
 * @package Samaritain\MigrationAssistant
 */

namespace Samaritain\MigrationAssistant;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Classe Ajax.
 */
class Ajax {

	const NONCE      = 'sama_ma_ajax';
	const CAPABILITY = 'manage_options';
	const LAST_SCAN  = 'sama_ma_last_scan';

	/**
	 * Enregistre les actions AJAX.
	 *
	 * @return void
	 */
	public function init() {
		add_action( 'wp_ajax_sama_ma_run_batch', array( $this, 'run_batch' ) );
		add_action( 'wp_ajax_sama_ma_finalize', array( $this, 'finalize' ) );
	}

	/**
	 * Clé de transient propre à l'utilisateur courant.
	 *
	 * @return string
	 */
	private function transient_key() {
		return 'sama_ma_scan_' . get_current_user_id();
	}

	/**
	 * Garde commune : nonce + capability.
	 *
	 * @return void
	 */
	private function guard() {
		if ( ! check_ajax_referer( self::NONCE, 'nonce', false ) || ! current_user_can( self::CAPABILITY ) ) {
			wp_send_json_error( array( 'message' => __( 'Requête non autorisée.', 'samaritain-migration-assistant' ) ), 403 );
		}
	}

	/**
	 * Exécute un lot de checks et fusionne les résultats en transient.
	 *
	 * @return void
	 */
	public function run_batch() {
		$this->guard();

		$ids   = isset( $_POST['ids'] ) ? array_map( 'sanitize_key', (array) wp_unslash( $_POST['ids'] ) ) : array();
		$reset = ! empty( $_POST['reset'] );

		$checker = new Security_Check();
		$valid   = array_intersect( $ids, $checker->get_check_ids() );

		$store = $reset ? array() : (array) get_transient( $this->transient_key() );

		$batch = array();
		foreach ( $checker->run( $valid ) as $result ) {
			$arr                  = $result->to_array();
			$store[ $result->id ] = $arr;
			$batch[]              = $arr;
		}

		set_transient( $this->transient_key(), $store, 10 * MINUTE_IN_SECONDS );

		wp_send_json_success( array( 'results' => $batch ) );
	}

	/**
	 * Clôture le scan : calcule le score, persiste, nettoie le transient.
	 *
	 * @return void
	 */
	public function finalize() {
		$this->guard();

		$store = (array) get_transient( $this->transient_key() );

		$results = array();
		foreach ( $store as $arr ) {
			$results[] = new Check_Result( (array) $arr );
		}

		$checker = new Security_Check();
		$score   = $checker->score( $results );

		$payload = array(
			'time'    => time(),
			'score'   => $score,
			'results' => array_values( $store ),
		);
		update_option( self::LAST_SCAN, $payload, false );
		delete_transient( $this->transient_key() );

		wp_send_json_success( $payload );
	}
}
