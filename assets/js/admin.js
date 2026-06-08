/* Samaritain Migration Assistant — script admin (squelette).
 * Le moteur de scan asynchrone par lots sera branché ici (Étape 3).
 */
( function () {
	'use strict';

	// Garde-fou : la config localisée doit être présente.
	if ( typeof window.samaMA === 'undefined' ) {
		return;
	}

	// Point d'extension : scan asynchrone à venir.
	// window.samaMA.ajaxUrl / window.samaMA.nonce sont disponibles.
}() );
