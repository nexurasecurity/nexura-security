/**
 * Nexura Security: passkey (WebAuthn) login and management.
 */
( function () {
	'use strict';

	var cfg = window.NEXURA_passkeys;
	if ( ! cfg ) {
		return;
	}
	var t = cfg.i18n || {};

	function supported() {
		return !! ( window.PublicKeyCredential && navigator.credentials && navigator.credentials.create );
	}

	function toB64u( buffer ) {
		var bytes = new Uint8Array( buffer );
		var str = '';
		for ( var i = 0; i < bytes.length; i++ ) {
			str += String.fromCharCode( bytes[ i ] );
		}
		return btoa( str ).replace( /\+/g, '-' ).replace( /\//g, '_' ).replace( /=+$/, '' );
	}

	function fromB64u( str ) {
		str = str.replace( /-/g, '+' ).replace( /_/g, '/' );
		while ( str.length % 4 ) {
			str += '=';
		}
		var bin = atob( str );
		var bytes = new Uint8Array( bin.length );
		for ( var i = 0; i < bin.length; i++ ) {
			bytes[ i ] = bin.charCodeAt( i );
		}
		return bytes.buffer;
	}

	function post( action, data ) {
		var body = new FormData();
		body.append( 'action', action );
		Object.keys( data || {} ).forEach( function ( k ) {
			body.append( k, data[ k ] );
		} );
		return fetch( cfg.ajax_url, { method: 'POST', body: body, credentials: 'same-origin' } )
			.then( function ( r ) {
				return r.json().catch( function () {
					return { success: false, data: { message: t.error } };
				} );
			} )
			.then( function ( json ) {
				if ( ! json || ! json.success ) {
					var msg = json && json.data && json.data.message ? json.data.message : t.error;
					throw new Error( msg );
				}
				return json.data;
			} );
	}

	function browserError( err ) {
		if ( err && ( err.name === 'NotAllowedError' || err.name === 'AbortError' ) ) {
			return t.cancelled;
		}
		if ( err && err.name === 'InvalidStateError' ) {
			return t.exists;
		}
		if ( err && err.name === 'SecurityError' ) {
			return t.insecure;
		}
		return ( err && err.message ) || t.error;
	}

	function showMsg( el, text, ok ) {
		if ( ! el ) {
			return;
		}
		el.textContent = text;
		el.style.color = ok ? '#00a32a' : '#d63638';
		el.style.display = text ? 'block' : 'none';
	}

	/* ---------- Login (wp-login.php) ---------- */

	function initLogin() {
		var wrap = document.getElementById( 'nexura-passkey-login' );
		var btn = document.getElementById( 'nexura-passkey-login-btn' );
		var msg = document.getElementById( 'nexura-passkey-login-msg' );
		if ( ! wrap || ! btn || ! supported() || ! window.isSecureContext ) {
			return;
		}
		// login_form prints it after the password field; show it first, above "or".
		var loginForm = document.getElementById( 'loginform' );
		if ( loginForm && wrap.parentNode === loginForm ) {
			loginForm.insertBefore( wrap, loginForm.firstChild );
		}
		wrap.style.display = 'block';

		btn.addEventListener( 'click', function () {
			var label = btn.innerHTML;
			btn.disabled = true;
			showMsg( msg, '' );

			var requestId;
			post( 'nexura_passkey_login_options', {} )
				.then( function ( opts ) {
					requestId = opts.request_id;
					var pk = opts.publicKey;
					pk.challenge = fromB64u( pk.challenge );
					pk.allowCredentials = ( pk.allowCredentials || [] ).map( function ( c ) {
						return { type: c.type, id: fromB64u( c.id ) };
					} );
					return navigator.credentials.get( { publicKey: pk } ).catch( function ( e ) {
						throw new Error( browserError( e ) );
					} );
				} )
				.then( function ( cred ) {
					var form = document.getElementById( 'loginform' );
					var remember = document.getElementById( 'rememberme' );
					var redirect = form ? form.querySelector( 'input[name="redirect_to"]' ) : null;
					return post( 'nexura_passkey_login_verify', {
						request_id: requestId,
						id: toB64u( cred.rawId ),
						clientDataJSON: toB64u( cred.response.clientDataJSON ),
						authenticatorData: toB64u( cred.response.authenticatorData ),
						signature: toB64u( cred.response.signature ),
						userHandle: cred.response.userHandle ? toB64u( cred.response.userHandle ) : '',
						remember: remember && remember.checked ? '1' : '',
						redirect_to: redirect ? redirect.value : ''
					} );
				} )
				.then( function ( data ) {
					window.location.href = data.redirect;
				} )
				.catch( function ( e ) {
					showMsg( msg, e.message || t.error );
					btn.disabled = false;
					btn.innerHTML = label;
				} );
		} );
	}

	/* ---------- Settings page (register / rename / delete) ---------- */

	function initSettings() {
		var section = document.getElementById( 'nexura-passkeys' );
		if ( ! section ) {
			return;
		}
		var msg = document.getElementById( 'nexura-passkeys-msg' );
		var addBtn = document.getElementById( 'nexura-passkey-add' );

		if ( addBtn ) {
			if ( ! supported() ) {
				addBtn.disabled = true;
				showMsg( msg, t.unsupported );
			} else if ( ! window.isSecureContext ) {
				addBtn.disabled = true;
				showMsg( msg, t.insecure );
			}

			addBtn.addEventListener( 'click', function () {
				var labelInput = document.getElementById( 'nexura-passkey-label' );
				var requestId;
				addBtn.disabled = true;
				showMsg( msg, t.working, true );

				post( 'nexura_passkey_register_options', { security: cfg.nonce } )
					.then( function ( opts ) {
						requestId = opts.request_id;
						var pk = opts.publicKey;
						pk.challenge = fromB64u( pk.challenge );
						pk.user.id = fromB64u( pk.user.id );
						pk.excludeCredentials = ( pk.excludeCredentials || [] ).map( function ( c ) {
							return { type: c.type, id: fromB64u( c.id ) };
						} );
						return navigator.credentials.create( { publicKey: pk } ).catch( function ( e ) {
							throw new Error( browserError( e ) );
						} );
					} )
					.then( function ( cred ) {
						return post( 'nexura_passkey_register_verify', {
							security: cfg.nonce,
							request_id: requestId,
							label: labelInput ? labelInput.value : '',
							clientDataJSON: toB64u( cred.response.clientDataJSON ),
							attestationObject: toB64u( cred.response.attestationObject )
						} );
					} )
					.then( function ( data ) {
						showMsg( msg, data.message, true );
						window.location.reload();
					} )
					.catch( function ( e ) {
						showMsg( msg, e.message || t.error );
						addBtn.disabled = false;
					} );
			} );
		}

		section.addEventListener( 'click', function ( ev ) {
			var target = ev.target;
			var row = target.closest ? target.closest( 'tr[data-id]' ) : null;
			if ( ! row ) {
				return;
			}
			var id = row.getAttribute( 'data-id' );

			if ( target.classList.contains( 'nexura-passkey-rename' ) ) {
				var name = window.prompt( t.rename_prompt, target.getAttribute( 'data-label' ) || '' );
				if ( name === null || ! name.trim() ) {
					return;
				}
				target.disabled = true;
				post( 'nexura_passkey_rename', { security: cfg.nonce, id: id, label: name } )
					.then( function ( data ) {
						var cell = row.querySelector( '.nexura-passkey-label strong' );
						if ( cell ) {
							cell.textContent = data.label;
						}
						target.setAttribute( 'data-label', data.label );
						showMsg( msg, data.message, true );
					} )
					.catch( function ( e ) {
						showMsg( msg, e.message );
					} )
					.then( function () {
						target.disabled = false;
					} );
			} else if ( target.classList.contains( 'nexura-passkey-delete' ) ) {
				if ( ! window.confirm( t.delete_confirm ) ) {
					return;
				}
				target.disabled = true;
				post( 'nexura_passkey_delete', { security: cfg.nonce, id: id } )
					.then( function ( data ) {
						showMsg( msg, data.message, true );
						window.location.reload();
					} )
					.catch( function ( e ) {
						showMsg( msg, e.message );
						target.disabled = false;
					} );
			}
		} );
	}

	function ready() {
		initLogin();
		initSettings();
	}

	if ( document.readyState === 'loading' ) {
		document.addEventListener( 'DOMContentLoaded', ready );
	} else {
		ready();
	}
}() );
