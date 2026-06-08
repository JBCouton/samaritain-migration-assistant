/* Samaritain Migration Assistant — script admin.
 * Scan de sécurité asynchrone par lots : le serveur exécute les checks et
 * persiste le score ; le client orchestre la progression puis recharge.
 */
( function () {
	'use strict';

	if ( typeof window.samaMA === 'undefined' ) {
		return;
	}

	var cfg = window.samaMA;

	function postForm( data ) {
		var body = new URLSearchParams();
		Object.keys( data ).forEach( function ( key ) {
			var val = data[ key ];
			if ( Array.isArray( val ) ) {
				val.forEach( function ( v ) {
					body.append( key + '[]', v );
				} );
			} else {
				body.append( key, val );
			}
		} );

		return fetch( cfg.ajaxUrl, {
			method: 'POST',
			credentials: 'same-origin',
			headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
			body: body.toString(),
		} ).then( function ( r ) {
			return r.json();
		} );
	}

	function chunk( arr, size ) {
		var out = [];
		for ( var i = 0; i < arr.length; i += size ) {
			out.push( arr.slice( i, i + size ) );
		}
		return out;
	}

	function setProgress( done, total ) {
		var fill = document.getElementById( 'sama-ma-progress-fill' );
		var label = document.getElementById( 'sama-ma-progress-label' );
		var pct = total ? Math.round( ( done / total ) * 100 ) : 0;
		if ( fill ) {
			fill.style.width = pct + '%';
		}
		if ( label ) {
			label.textContent = cfg.i18n.scanning + ' ' + pct + '%';
		}
	}

	function runScan( button ) {
		var ids = cfg.checkIds || [];
		var batches = chunk( ids, cfg.batchSize || 4 );
		var total = ids.length;
		var done = 0;

		var progress = document.getElementById( 'sama-ma-progress' );
		if ( progress ) {
			progress.hidden = false;
		}
		button.disabled = true;
		setProgress( 0, total );

		// Exécute les lots en séquence pour ne pas saturer le serveur.
		var seq = Promise.resolve();
		batches.forEach( function ( batch, index ) {
			seq = seq.then( function () {
				return postForm( {
					action: 'sama_ma_run_batch',
					nonce: cfg.nonce,
					ids: batch,
					reset: 0 === index ? 1 : 0,
				} ).then( function ( res ) {
					if ( ! res || ! res.success ) {
						throw new Error( 'batch failed' );
					}
					done += batch.length;
					setProgress( done, total );
				} );
			} );
		} );

		seq.then( function () {
			return postForm( { action: 'sama_ma_finalize', nonce: cfg.nonce } );
		} ).then( function ( res ) {
			if ( ! res || ! res.success ) {
				throw new Error( 'finalize failed' );
			}
			var label = document.getElementById( 'sama-ma-progress-label' );
			if ( label ) {
				label.textContent = cfg.i18n.done;
			}
			// Le rendu est fait côté serveur : on recharge pour l'afficher.
			window.location.reload();
		} ).catch( function () {
			button.disabled = false;
			var label = document.getElementById( 'sama-ma-progress-label' );
			if ( label ) {
				label.textContent = cfg.i18n.error;
			}
		} );
	}

	document.addEventListener( 'DOMContentLoaded', function () {
		var button = document.getElementById( 'sama-ma-scan' );
		if ( button ) {
			button.addEventListener( 'click', function () {
				runScan( button );
			} );
		}
	} );
}() );
