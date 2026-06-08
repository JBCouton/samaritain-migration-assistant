<?php
/**
 * Objet résultat d'une vérification de sécurité.
 *
 * @package Samaritain\MigrationAssistant
 */

namespace Samaritain\MigrationAssistant;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Valeur immuable décrivant l'issue d'un check.
 */
class Check_Result {

	// Statuts.
	const STATUS_PASS    = 'pass';    // Aucun problème.
	const STATUS_FAIL    = 'fail';    // Problème confirmé (pénalise le score).
	const STATUS_NEUTRAL = 'neutral'; // Non vérifiable / non applicable (ne pénalise pas).

	// Criticités.
	const SEVERITY_HIGH   = 'high';
	const SEVERITY_MEDIUM = 'medium';
	const SEVERITY_LOW    = 'low';

	// Fiabilité (méthode de détection).
	const TIER_DETERMINISTIC = 'deterministic'; // 🔍 lecture config, 0 faux positif.
	const TIER_HTTP_CONTENT  = 'http_content';  // 🌐 résultat binaire validé par contenu.
	const TIER_HTTP_HEADER   = 'http_header';   // ⚠️ sensible CDN/WAF, garde-fous.

	/** @var string */
	public $id;
	/** @var string */
	public $label;
	/** @var string */
	public $category;
	/** @var string */
	public $tier;
	/** @var string */
	public $severity;
	/** @var string */
	public $status;
	/** @var string Message orienté utilisateur (constat). */
	public $message;
	/** @var string Impact concret du problème. */
	public $impact;
	/** @var string Fonctionnalité Samaritain Security qui y répond (conversion). */
	public $samaritain_feature;

	/**
	 * @param array<string,mixed> $data Champs du résultat.
	 */
	public function __construct( array $data ) {
		$this->id                 = isset( $data['id'] ) ? (string) $data['id'] : '';
		$this->label              = isset( $data['label'] ) ? (string) $data['label'] : '';
		$this->category           = isset( $data['category'] ) ? (string) $data['category'] : '';
		$this->tier               = isset( $data['tier'] ) ? (string) $data['tier'] : self::TIER_DETERMINISTIC;
		$this->severity           = isset( $data['severity'] ) ? (string) $data['severity'] : self::SEVERITY_LOW;
		$this->status             = isset( $data['status'] ) ? (string) $data['status'] : self::STATUS_NEUTRAL;
		$this->message            = isset( $data['message'] ) ? (string) $data['message'] : '';
		$this->impact             = isset( $data['impact'] ) ? (string) $data['impact'] : '';
		$this->samaritain_feature = isset( $data['samaritain_feature'] ) ? (string) $data['samaritain_feature'] : '';
	}

	/**
	 * Le check a-t-il échoué (problème confirmé) ?
	 *
	 * @return bool
	 */
	public function is_fail() {
		return self::STATUS_FAIL === $this->status;
	}

	/**
	 * Poids de pénalité selon la criticité (uniquement si FAIL).
	 *
	 * @return int
	 */
	public function penalty() {
		if ( ! $this->is_fail() ) {
			return 0;
		}
		switch ( $this->severity ) {
			case self::SEVERITY_HIGH:
				return 15;
			case self::SEVERITY_MEDIUM:
				return 7;
			default:
				return 3;
		}
	}

	/**
	 * Représentation sérialisable (pour AJAX / cache).
	 *
	 * @return array<string,mixed>
	 */
	public function to_array() {
		return array(
			'id'                 => $this->id,
			'label'              => $this->label,
			'category'           => $this->category,
			'tier'               => $this->tier,
			'severity'           => $this->severity,
			'status'             => $this->status,
			'message'            => $this->message,
			'impact'             => $this->impact,
			'samaritain_feature' => $this->samaritain_feature,
		);
	}
}
