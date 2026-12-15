<?php
namespace Nexura_Security;

use Nexura_Security\WebAuthn\Verifier;
use Nexura_Security\WebAuthn\Verification_Exception;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

require_once NEXURA_PLUGIN_DIR . 'includes/lib/webauthn/class-webauthn.php';

/**
 * Class Passkeys
 *
 * Passkey (WebAuthn / FIDO2) login. Users register passkeys on the Nexura 2FA page and
 * sign in from wp-login.php without a password. A passkey proves both possession (the
 * device) and the user (fingerprint, face or PIN), so it also satisfies 2FA.
 *
 * Storage (user meta):
 *  - NEXURA_passkeys            array keyed by credential ID (base64url): id, public_key
 *                               (COSE, base64url), alg, sign_count, label, created, last_used.
 *  - NEXURA_passkey_user_handle random WebAuthn user handle (base64url). Not the user ID,
 *                               so a passkey never reveals which account it belongs to.
 */
class Passkeys {

	const META_KEYS         = 'NEXURA_passkeys';
	const META_HANDLE       = 'NEXURA_passkey_user_handle';
	const OPTION_IN_USE     = 'NEXURA_passkeys_in_use';
	const MAX_PER_USER      = 20;
	const LOGIN_TTL         = 120;
	const REGISTER_TTL      = 300;
	const MAX_LABEL_LENGTH  = 50;
	const MANAGE_NONCE      = 'nexura_passkeys_manage';

	/**
	 * True while a passkey login runs, so 2FA does not ask for a second code.
	 *
	 * @var bool
	 */
	private static $passkey_login = false;

	/**
	 * Registers hooks.
	 */
	public function init() {
		add_action( 'wp_ajax_nexura_passkey_register_options', array( $this, 'ajax_register_options' ) );
		add_action( 'wp_ajax_nexura_passkey_register_verify', array( $this, 'ajax_register_verify' ) );
		add_action( 'wp_ajax_nexura_passkey_rename', array( $this, 'ajax_rename' ) );
		add_action( 'wp_ajax_nexura_passkey_delete', array( $this, 'ajax_delete' ) );

		foreach ( array( 'wp_ajax_', 'wp_ajax_nopriv_' ) as $prefix ) {
			add_action( $prefix . 'nexura_passkey_login_options', array( $this, 'ajax_login_options' ) );
			add_action( $prefix . 'nexura_passkey_login_verify', array( $this, 'ajax_login_verify' ) );
		}

		add_action( 'login_form', array( $this, 'render_login_button' ) );
		add_action( 'login_enqueue_scripts', array( $this, 'enqueue_login_assets' ) );
		add_action( 'deleted_user', array( $this, 'refresh_in_use_flag' ) );
	}

	/**
	 * Whether the current request is a passkey login (it counts as 2FA).
	 *
	 * @return bool
	 */
	public static function is_passkey_login() {
		return self::$passkey_login;
	}

	/**
	 * Whether this server can verify passkeys.
	 *
	 * @return bool
	 */
	public static function is_supported() {
		return function_exists( 'openssl_verify' ) && function_exists( 'hash' ) && PHP_INT_SIZE >= 8;
	}

	/**
	 * The relying party ID: the host name of the login page.
	 *
	 * @return string
	 */
	public static function get_rp_id() {
		$host = wp_parse_url( site_url(), PHP_URL_HOST );
		/**
		 * Filters the WebAuthn relying party ID (a host name such as example.com).
		 * Passkeys registered for one RP ID do not work for another.
		 *
		 * @param string $host Host name of site_url().
		 */
		return (string) apply_filters( 'nexura_passkey_rp_id', strtolower( (string) $host ) );
	}

	/**
	 * Origins the browser may report for this site.
	 *
	 * @return string[]
	 */
	public static function get_allowed_origins() {
		$origins = array();
		foreach ( array( site_url(), home_url(), admin_url(), wp_login_url() ) as $url ) {
			$parts = wp_parse_url( $url );
			if ( empty( $parts['scheme'] ) || empty( $parts['host'] ) ) {
				continue;
			}
			$origin = strtolower( $parts['scheme'] . '://' . $parts['host'] );
			if ( ! empty( $parts['port'] ) ) {
				$origin .= ':' . (int) $parts['port'];
			}
			$origins[] = $origin;
		}
		/**
		 * Filters the origins (scheme://host[:port]) passkey responses may come from.
		 *
		 * @param string[] $origins Origins of the site, home, admin and login URLs.
		 */
		return (array) apply_filters( 'nexura_passkey_allowed_origins', array_values( array_unique( $origins ) ) );
	}

	/**
	 * Browsers only allow passkeys on HTTPS or on localhost.
	 *
	 * @return bool
	 */
	public static function is_secure_context() {
		$host = self::get_rp_id();
		return is_ssl() || 'localhost' === $host || '.localhost' === substr( $host, -10 ) || '127.0.0.1' === $host;
	}

	/**
	 * Returns a user's passkeys.
	 *
	 * @param int $user_id User ID.
	 * @return array
	 */
	public static function get_user_passkeys( $user_id ) {
		$keys = get_user_meta( $user_id, self::META_KEYS, true );
		return is_array( $keys ) ? $keys : array();
	}

	/**
	 * Whether a user has at least one passkey.
	 *
	 * @param int $user_id User ID.
	 * @return bool
	 */
	public static function user_has_passkeys( $user_id ) {
		return ! empty( self::get_user_passkeys( $user_id ) );
	}

	/**
	 * Builds the verifier for this site.
	 *
	 * @return Verifier
	 */
	private function verifier() {
		return new Verifier( self::get_rp_id(), self::get_allowed_origins() );
	}

	/* ---------------------------------------------------------------------
	 * Challenges: random, one-time, short-lived, stored server side.
	 * ------------------------------------------------------------------ */

	/**
	 * Creates and stores a challenge.
	 *
	 * @param string $type    'login' or 'register'.
	 * @param int    $user_id User the challenge belongs to (0 for login).
	 * @param int    $ttl     Lifetime in seconds.
	 * @return array { request_id, challenge (base64url) }
	 */
	private function create_challenge( $type, $user_id, $ttl ) {
		$request_id = wp_generate_password( 32, false, false );
		$challenge  = random_bytes( 32 );
		set_transient(
			'NEXURA_pk_' . $type . '_' . md5( $request_id ),
			array(
				'challenge' => Verifier::b64u_encode( $challenge ),
				'user'      => (int) $user_id,
				'expires'   => time() + $ttl,
			),
			$ttl
		);
		return array(
			'request_id' => $request_id,
			'challenge'  => Verifier::b64u_encode( $challenge ),
		);
	}

	/**
	 * Fetches and deletes a challenge; a challenge can be used only once.
	 *
	 * @param string $type       'login' or 'register'.
	 * @param string $request_id Request ID sent to the browser.
	 * @param int    $user_id    Expected user (registration only).
	 * @return string|false Raw challenge bytes, or false.
	 */
	private function consume_challenge( $type, $request_id, $user_id = 0 ) {
		if ( ! is_string( $request_id ) || ! preg_match( '/^[A-Za-z0-9]{32}$/', $request_id ) ) {
			return false;
		}
		$key  = 'NEXURA_pk_' . $type . '_' . md5( $request_id );
		$data = get_transient( $key );
		delete_transient( $key );
		if ( ! is_array( $data ) || empty( $data['challenge'] ) || empty( $data['expires'] ) || $data['expires'] < time() ) {
			return false;
		}
		if ( (int) $data['user'] !== (int) $user_id ) {
			return false;
		}
		return Verifier::b64u_decode( $data['challenge'] );
	}

	/**
	 * Limits how many login challenges one IP can request, so the endpoint cannot be
	 * used to flood the database with transients.
	 *
	 * @return bool True when the limit is reached.
	 */
	private function login_rate_limited() {
		$key   = 'NEXURA_pk_rate_' . md5( $this->client_ip() );
		$count = (int) get_transient( $key );
		if ( $count >= 30 ) {
			return true;
		}
		set_transient( $key, $count + 1, 5 * MINUTE_IN_SECONDS );
		return false;
	}

	/**
	 * Client IP from the shared, spoof-safe detection.
	 *
	 * @return string
	 */
	private function client_ip() {
		if ( class_exists( '\Nexura_Security\Attack_Logger' ) ) {
			return (string) Attack_Logger::get_client_ip();
		}
		$ip = isset( $_SERVER['REMOTE_ADDR'] ) ? sanitize_text_field( wp_unslash( $_SERVER['REMOTE_ADDR'] ) ) : '';
		return filter_var( $ip, FILTER_VALIDATE_IP ) ? $ip : '0.0.0.0';
	}

	/**
	 * Returns a WP_Error when the visitor's IP is locked out by brute-force protection.
	 *
	 * @return \WP_Error|null
	 */
	private function lockout_error() {
		if ( class_exists( '\Nexura_Security\Login_Protection' ) ) {
			$result = ( new Login_Protection() )->check_login_attempts( null, '', '' );
			if ( is_wp_error( $result ) ) {
				return $result;
			}
		}
		return null;
	}

	/**
	 * Reads a base64url field from the POST body and decodes it.
	 *
	 * @param string $field   Field name.
	 * @param int    $max_len Maximum encoded length.
	 * @return string|false
	 */
	private function post_b64u( $field, $max_len = 4096 ) {
		// phpcs:ignore WordPress.Security.NonceVerification.Missing -- Callers verify a nonce or a one-time WebAuthn challenge.
		$value = isset( $_POST[ $field ] ) ? sanitize_text_field( wp_unslash( $_POST[ $field ] ) ) : '';
		if ( '' === $value || strlen( $value ) > $max_len ) {
			return false;
		}
		return Verifier::b64u_decode( $value );
	}

	/* ---------------------------------------------------------------------
	 * Registration and management (logged-in users, own account only).
	 * ------------------------------------------------------------------ */

	/**
	 * Checks the nonce and login for management requests.
	 *
	 * @return \WP_User
	 */
	private function require_manage_request() {
		check_ajax_referer( self::MANAGE_NONCE, 'security' );
		$user = wp_get_current_user();
		if ( ! $user || ! $user->exists() ) {
			wp_send_json_error( array( 'message' => __( 'Not logged in.', 'nexura-security' ) ), 403 );
		}
		return $user;
	}

	/**
	 * Returns the options for navigator.credentials.create().
	 */
	public function ajax_register_options() {
		$user = $this->require_manage_request();

		if ( ! self::is_supported() ) {
			wp_send_json_error( array( 'message' => __( 'Your server cannot verify passkeys (the PHP OpenSSL extension is missing).', 'nexura-security' ) ) );
		}
		$keys = self::get_user_passkeys( $user->ID );
		if ( count( $keys ) >= self::MAX_PER_USER ) {
			wp_send_json_error( array( 'message' => __( 'You have reached the maximum number of passkeys. Delete one first.', 'nexura-security' ) ) );
		}

		$handle = get_user_meta( $user->ID, self::META_HANDLE, true );
		if ( ! is_string( $handle ) || false === Verifier::b64u_decode( $handle ) || '' === $handle ) {
			$handle = Verifier::b64u_encode( random_bytes( 32 ) );
			update_user_meta( $user->ID, self::META_HANDLE, $handle );
		}

		$challenge = $this->create_challenge( 'register', $user->ID, self::REGISTER_TTL );
		$rp_name   = wp_specialchars_decode( get_bloginfo( 'name' ), ENT_QUOTES );
		$exclude   = array();
		foreach ( $keys as $key ) {
			$exclude[] = array(
				'type' => 'public-key',
				'id'   => $key['id'],
			);
		}

		wp_send_json_success(
			array(
				'request_id' => $challenge['request_id'],
				'publicKey'  => array(
					'challenge'              => $challenge['challenge'],
					'rp'                     => array(
						'name' => '' !== $rp_name ? $rp_name : self::get_rp_id(),
						'id'   => self::get_rp_id(),
					),
					'user'                   => array(
						'id'          => $handle,
						'name'        => $user->user_login,
						'displayName' => $user->display_name ? $user->display_name : $user->user_login,
					),
					'pubKeyCredParams'       => array(
						array(
							'type' => 'public-key',
							'alg'  => -7,
						),
						array(
							'type' => 'public-key',
							'alg'  => -8,
						),
						array(
							'type' => 'public-key',
							'alg'  => -257,
						),
					),
					'timeout'                => self::REGISTER_TTL * 1000,
					'attestation'            => 'none',
					'authenticatorSelection' => array(
						'residentKey'        => 'required',
						'requireResidentKey' => true,
						'userVerification'   => 'required',
					),
					'excludeCredentials'     => $exclude,
				),
			)
		);
	}

	// phpcs:disable WordPress.Security.NonceVerification.Missing -- every handler below calls require_manage_request(), which runs check_ajax_referer().

	/**
	 * Verifies a new passkey and saves it.
	 */
	public function ajax_register_verify() {
		$user = $this->require_manage_request();

		$request_id = isset( $_POST['request_id'] ) ? sanitize_text_field( wp_unslash( $_POST['request_id'] ) ) : '';
		$challenge  = $this->consume_challenge( 'register', $request_id, $user->ID );
		if ( false === $challenge ) {
			wp_send_json_error( array( 'message' => __( 'The request expired. Please try again.', 'nexura-security' ) ) );
		}

		$client_data = $this->post_b64u( 'clientDataJSON', 8192 );
		$attestation = $this->post_b64u( 'attestationObject', 65536 );
		if ( false === $client_data || false === $attestation ) {
			wp_send_json_error( array( 'message' => __( 'Invalid passkey response.', 'nexura-security' ) ) );
		}

		try {
			$result = $this->verifier()->verify_registration( $client_data, $attestation, $challenge, true );
		} catch ( Verification_Exception $e ) {
			wp_send_json_error(
				array(
					/* translators: %s: technical reason the passkey was rejected. */
					'message' => sprintf( __( 'The passkey could not be verified: %s', 'nexura-security' ), $e->getMessage() ),
				)
			);
		}

		$id   = Verifier::b64u_encode( $result['credential_id'] );
		$keys = self::get_user_passkeys( $user->ID );
		if ( isset( $keys[ $id ] ) ) {
			wp_send_json_error( array( 'message' => __( 'This passkey is already registered.', 'nexura-security' ) ) );
		}
		if ( count( $keys ) >= self::MAX_PER_USER ) {
			wp_send_json_error( array( 'message' => __( 'You have reached the maximum number of passkeys. Delete one first.', 'nexura-security' ) ) );
		}

		$label = $this->sanitize_label( isset( $_POST['label'] ) ? sanitize_text_field( wp_unslash( $_POST['label'] ) ) : '' );
		if ( '' === $label ) {
			/* translators: %d: passkey number. */
			$label = sprintf( __( 'Passkey %d', 'nexura-security' ), count( $keys ) + 1 );
		}

		$keys[ $id ] = array(
			'id'         => $id,
			'public_key' => Verifier::b64u_encode( $result['public_key'] ),
			'alg'        => (int) $result['alg'],
			'sign_count' => (int) $result['sign_count'],
			'label'      => $label,
			'created'    => time(),
			'last_used'  => 0,
		);
		update_user_meta( $user->ID, self::META_KEYS, $keys );
		update_option( self::OPTION_IN_USE, '1', true );

		/**
		 * Fires after a user registers a passkey.
		 *
		 * @param \WP_User $user  The user.
		 * @param string   $label Passkey name.
		 */
		do_action( 'nexura_passkey_registered', $user, $label );

		wp_send_json_success( array( 'message' => __( 'Passkey added.', 'nexura-security' ) ) );
	}

	/**
	 * Renames one of the current user's passkeys.
	 */
	public function ajax_rename() {
		$user  = $this->require_manage_request();
		$id    = isset( $_POST['id'] ) ? sanitize_text_field( wp_unslash( $_POST['id'] ) ) : '';
		$label = $this->sanitize_label( isset( $_POST['label'] ) ? sanitize_text_field( wp_unslash( $_POST['label'] ) ) : '' );
		$keys  = self::get_user_passkeys( $user->ID );

		if ( '' === $id || ! isset( $keys[ $id ] ) ) {
			wp_send_json_error( array( 'message' => __( 'Passkey not found.', 'nexura-security' ) ) );
		}
		if ( '' === $label ) {
			wp_send_json_error( array( 'message' => __( 'Please enter a name.', 'nexura-security' ) ) );
		}
		$keys[ $id ]['label'] = $label;
		update_user_meta( $user->ID, self::META_KEYS, $keys );
		wp_send_json_success(
			array(
				'message' => __( 'Passkey renamed.', 'nexura-security' ),
				'label'   => $label,
			)
		);
	}

	/**
	 * Deletes one of the current user's passkeys.
	 */
	public function ajax_delete() {
		$user = $this->require_manage_request();
		$id   = isset( $_POST['id'] ) ? sanitize_text_field( wp_unslash( $_POST['id'] ) ) : '';
		$keys = self::get_user_passkeys( $user->ID );

		if ( '' === $id || ! isset( $keys[ $id ] ) ) {
			wp_send_json_error( array( 'message' => __( 'Passkey not found.', 'nexura-security' ) ) );
		}
		$label = $keys[ $id ]['label'];
		unset( $keys[ $id ] );
		if ( empty( $keys ) ) {
			delete_user_meta( $user->ID, self::META_KEYS );
			$this->refresh_in_use_flag();
		} else {
			update_user_meta( $user->ID, self::META_KEYS, $keys );
		}

		/**
		 * Fires after a user deletes a passkey.
		 *
		 * @param \WP_User $user  The user.
		 * @param string   $label Passkey name.
		 */
		do_action( 'nexura_passkey_deleted', $user, $label );

		wp_send_json_success( array( 'message' => __( 'Passkey deleted.', 'nexura-security' ) ) );
	}
	// phpcs:enable WordPress.Security.NonceVerification.Missing

	/**
	 * Keeps the "someone has a passkey" flag in sync, so the login button only shows
	 * on sites that use passkeys.
	 */
	public function refresh_in_use_flag() {
		$ids = get_users(
			array(
				'meta_key' => self::META_KEYS, // phpcs:ignore WordPress.DB.SlowDBQuery.slow_db_query_meta_key -- Runs only when a passkey or user is deleted.
				'number'   => 1,
				'fields'   => 'ID',
			)
		);
		update_option( self::OPTION_IN_USE, empty( $ids ) ? '0' : '1', true );
	}

	/**
	 * Cleans a passkey name.
	 *
	 * @param string $label Raw name.
	 * @return string
	 */
	private function sanitize_label( $label ) {
		$label = trim( preg_replace( '/\s+/', ' ', (string) $label ) );
		if ( function_exists( 'mb_substr' ) ) {
			return mb_substr( $label, 0, self::MAX_LABEL_LENGTH );
		}
		return substr( $label, 0, self::MAX_LABEL_LENGTH );
	}

	/* ---------------------------------------------------------------------
	 * Login.
	 * ------------------------------------------------------------------ */

	/**
	 * Returns the options for navigator.credentials.get().
	 */
	public function ajax_login_options() {
		// No nonce: login pages are often cached and the visitor has no session yet.
		// The one-time server-side challenge is what protects this flow.
		if ( ! self::is_supported() ) {
			wp_send_json_error( array( 'message' => __( 'Passkey login is not available on this server.', 'nexura-security' ) ) );
		}
		$locked = $this->lockout_error();
		if ( $locked ) {
			wp_send_json_error( array( 'message' => wp_strip_all_tags( $locked->get_error_message() ) ), 403 );
		}
		if ( $this->login_rate_limited() ) {
			wp_send_json_error( array( 'message' => __( 'Too many requests. Please wait a few minutes and try again.', 'nexura-security' ) ), 429 );
		}

		$challenge = $this->create_challenge( 'login', 0, self::LOGIN_TTL );
		wp_send_json_success(
			array(
				'request_id' => $challenge['request_id'],
				'publicKey'  => array(
					'challenge'        => $challenge['challenge'],
					'rpId'             => self::get_rp_id(),
					'timeout'          => self::LOGIN_TTL * 1000,
					'userVerification' => 'required',
					'allowCredentials' => array(),
				),
			)
		);
	}

	/**
	 * Verifies a passkey assertion and logs the user in.
	 */
	public function ajax_login_verify() {
		// phpcs:disable WordPress.Security.NonceVerification.Missing -- Protected by the one-time WebAuthn challenge.
		$locked = $this->lockout_error();
		if ( $locked ) {
			wp_send_json_error( array( 'message' => wp_strip_all_tags( $locked->get_error_message() ) ), 403 );
		}

		$request_id = isset( $_POST['request_id'] ) ? sanitize_text_field( wp_unslash( $_POST['request_id'] ) ) : '';
		$challenge  = $this->consume_challenge( 'login', $request_id, 0 );
		if ( false === $challenge ) {
			wp_send_json_error( array( 'message' => __( 'The login request expired. Please try again.', 'nexura-security' ) ) );
		}

		$cred_id     = isset( $_POST['id'] ) ? sanitize_text_field( wp_unslash( $_POST['id'] ) ) : '';
		$handle      = isset( $_POST['userHandle'] ) ? sanitize_text_field( wp_unslash( $_POST['userHandle'] ) ) : '';
		$client_data = $this->post_b64u( 'clientDataJSON', 8192 );
		$auth_data   = $this->post_b64u( 'authenticatorData', 8192 );
		$signature   = $this->post_b64u( 'signature', 2048 );
		$remember    = ! empty( $_POST['remember'] );
		$redirect    = isset( $_POST['redirect_to'] ) ? esc_url_raw( wp_unslash( $_POST['redirect_to'] ) ) : '';
		// phpcs:enable WordPress.Security.NonceVerification.Missing

		$user = null;
		if ( '' !== $handle && strlen( $handle ) <= 128 && false !== Verifier::b64u_decode( $handle ) ) {
			$found = get_users(
				array(
					'meta_key'   => self::META_HANDLE, // phpcs:ignore WordPress.DB.SlowDBQuery.slow_db_query_meta_key -- Single indexed lookup at login.
					'meta_value' => $handle, // phpcs:ignore WordPress.DB.SlowDBQuery.slow_db_query_meta_value -- Single indexed lookup at login.
					'number'     => 1,
				)
			);
			$user  = ! empty( $found ) ? $found[0] : null;
		}

		$keys = $user ? self::get_user_passkeys( $user->ID ) : array();
		if ( ! $user || '' === $cred_id || ! isset( $keys[ $cred_id ] ) || false === $client_data || false === $auth_data || false === $signature ) {
			$this->login_failed( $user );
			wp_send_json_error( array( 'message' => __( 'This passkey is not registered on this site. Log in with your password and add it on the Nexura 2FA page.', 'nexura-security' ) ) );
		}

		$key        = $keys[ $cred_id ];
		$public_key = Verifier::b64u_decode( $key['public_key'] );

		try {
			$new_count = $this->verifier()->verify_assertion( $client_data, $auth_data, $signature, (string) $public_key, (int) $key['sign_count'], $challenge, true );
		} catch ( Verification_Exception $e ) {
			$this->login_failed( $user );
			wp_send_json_error( array( 'message' => __( 'Passkey verification failed. Please try again.', 'nexura-security' ) ) );
		}

		$keys[ $cred_id ]['sign_count'] = $new_count;
		$keys[ $cred_id ]['last_used']  = time();
		update_user_meta( $user->ID, self::META_KEYS, $keys );

		// Passkeys are two factors (device + biometric/PIN): 2FA must not ask again.
		self::$passkey_login = true;

		wp_set_current_user( $user->ID, $user->user_login );
		wp_set_auth_cookie( $user->ID, $remember, is_ssl() );
		do_action( 'wp_login', $user->user_login, $user ); // phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedHooknameFound -- Core hook: audit log, lockout reset, last login.

		/**
		 * Fires after a successful passkey login.
		 *
		 * @param \WP_User $user  The user.
		 * @param string   $label Name of the passkey used.
		 */
		do_action( 'nexura_passkey_login_success', $user, $key['label'] );

		$requested   = $redirect;
		$redirect_to = '' !== $redirect ? $redirect : admin_url();
		$redirect_to = apply_filters( 'login_redirect', $redirect_to, $requested, $user ); // phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedHooknameFound -- Core hook.
		if ( ( empty( $redirect_to ) || admin_url() === $redirect_to ) && ! $user->has_cap( 'read' ) ) {
			$redirect_to = home_url();
		}
		wp_send_json_success( array( 'redirect' => wp_validate_redirect( $redirect_to, admin_url() ) ) );
	}

	/**
	 * Records a failed passkey login so brute-force protection counts it.
	 *
	 * @param \WP_User|null $user User, when known.
	 */
	private function login_failed( $user ) {
		$login = $user ? $user->user_login : '';
		do_action( 'wp_login_failed', $login, new \WP_Error( 'nexura_passkey_failed', __( 'Passkey login failed.', 'nexura-security' ) ) ); // phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedHooknameFound -- Core hook.
	}

	/**
	 * Whether the login page shows the passkey button.
	 *
	 * @return bool
	 */
	private function show_login_button() {
		$show = self::is_supported() && '1' === get_option( self::OPTION_IN_USE, '0' );
		/**
		 * Filters whether wp-login.php shows "Log in with a passkey".
		 *
		 * @param bool $show True when at least one user has a passkey.
		 */
		return (bool) apply_filters( 'nexura_passkey_show_login_button', $show );
	}

	/**
	 * Adds the passkey button to the login form.
	 */
	public function render_login_button() {
		if ( ! $this->show_login_button() ) {
			return;
		}
		?>
		<div id="nexura-passkey-login" class="nexura-passkey-login" style="display:none; margin: 0 0 16px;">
			<button type="button" id="nexura-passkey-login-btn" class="button button-secondary button-large" style="width:100%; display:flex; align-items:center; justify-content:center; gap:8px;">
				<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="9" cy="8" r="4"/><path d="M2 21v-1a6 6 0 0 1 9.5-4.9"/><circle cx="18" cy="14" r="2.5"/><path d="M18 16.5V22m0-2h2"/></svg>
				<?php esc_html_e( 'Log in with a passkey', 'nexura-security' ); ?>
			</button>
			<p id="nexura-passkey-login-msg" role="alert" style="display:none; margin:8px 0 0; color:#d63638;"></p>
			<p style="text-align:center; margin:12px 0 0; color:#646970;">&mdash; <?php esc_html_e( 'or', 'nexura-security' ); ?> &mdash;</p>
		</div>
		<?php
	}

	/**
	 * Loads the passkey script on wp-login.php.
	 */
	public function enqueue_login_assets() {
		if ( ! $this->show_login_button() ) {
			return;
		}
		$this->enqueue_script();
	}

	/**
	 * Registers and localizes the shared passkey script.
	 */
	private function enqueue_script() {
		wp_enqueue_script( 'nexura-passkeys', NEXURA_PLUGIN_URL . 'public/js/nexura-passkeys.js', array(), NEXURA_VERSION, true );
		wp_localize_script(
			'nexura-passkeys',
			'NEXURA_passkeys',
			array(
				'ajax_url' => admin_url( 'admin-ajax.php' ),
				'nonce'    => is_user_logged_in() ? wp_create_nonce( self::MANAGE_NONCE ) : '',
				'i18n'     => array(
					'unsupported'   => __( 'This browser does not support passkeys.', 'nexura-security' ),
					'insecure'      => __( 'Passkeys need a secure (HTTPS) connection.', 'nexura-security' ),
					'cancelled'     => __( 'The passkey request was cancelled or timed out.', 'nexura-security' ),
					'error'         => __( 'Something went wrong. Please try again.', 'nexura-security' ),
					'working'       => __( 'Waiting for your passkey…', 'nexura-security' ),
					'login'         => __( 'Log in with a passkey', 'nexura-security' ),
					'add'           => __( 'Add a passkey', 'nexura-security' ),
					'exists'        => __( 'This device already has a passkey for your account.', 'nexura-security' ),
					'rename_prompt' => __( 'New name for this passkey:', 'nexura-security' ),
					'delete_confirm'=> __( 'Delete this passkey? You will no longer be able to log in with it.', 'nexura-security' ),
				),
			)
		);
	}

	/* ---------------------------------------------------------------------
	 * Settings section (2FA settings page).
	 * ------------------------------------------------------------------ */

	/**
	 * Renders the passkey list and "Add a passkey" form for the current user.
	 *
	 * @param \WP_User $user Current user.
	 */
	public function render_settings_section( $user ) {
		$this->enqueue_script();
		$keys     = self::get_user_passkeys( $user->ID );
		$date_fmt = get_option( 'date_format' ) . ' ' . get_option( 'time_format' );
		$box      = 'background: var(--nexura-bg-card, #111827); color: var(--nexura-text-primary, #f1f5f9); border: 1px solid var(--nexura-border, rgba(99, 102, 241, 0.15)); padding: 20px; border-radius: 8px;';
		?>
		<div class="nexura-card nexura-fade-in" id="nexura-passkeys" style="max-width: 1000px; margin: 20px 0;">
			<h2><span class="nexura-card-icon"><svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="9" cy="8" r="4"/><path d="M2 21v-1a6 6 0 0 1 9.5-4.9"/><circle cx="18" cy="14" r="2.5"/><path d="M18 16.5V22m0-2h2"/></svg></span> <?php esc_html_e( 'Passkeys', 'nexura-security' ); ?></h2>
			<p style="color: var(--nexura-text-secondary, #94a3b8);">
				<?php esc_html_e( 'Log in with your fingerprint, face, screen lock or a security key instead of a password. A passkey cannot be phished or guessed, and it counts as two-factor authentication, so you will not be asked for a code.', 'nexura-security' ); ?>
			</p>

			<?php if ( ! self::is_supported() ) : ?>
				<div class="notice notice-error inline"><p><?php esc_html_e( 'Passkeys are not available: the PHP OpenSSL extension is missing on this server.', 'nexura-security' ); ?></p></div>
			<?php elseif ( ! self::is_secure_context() ) : ?>
				<div class="notice notice-warning inline"><p><?php esc_html_e( 'Browsers only allow passkeys on HTTPS sites. Enable SSL for your site to use passkeys.', 'nexura-security' ); ?></p></div>
			<?php endif; ?>

			<div style="<?php echo esc_attr( $box ); ?>">
				<?php if ( empty( $keys ) ) : ?>
					<p id="nexura-passkeys-empty" style="margin-top:0; color: var(--nexura-text-secondary, #94a3b8);"><?php esc_html_e( 'You have not added a passkey yet.', 'nexura-security' ); ?></p>
				<?php else : ?>
					<table class="widefat striped" style="margin-bottom: 16px;">
						<thead>
							<tr>
								<th><?php esc_html_e( 'Name', 'nexura-security' ); ?></th>
								<th><?php esc_html_e( 'Added', 'nexura-security' ); ?></th>
								<th><?php esc_html_e( 'Last used', 'nexura-security' ); ?></th>
								<th style="text-align:right;"><?php esc_html_e( 'Actions', 'nexura-security' ); ?></th>
							</tr>
						</thead>
						<tbody>
							<?php foreach ( $keys as $key ) : ?>
								<tr data-id="<?php echo esc_attr( $key['id'] ); ?>">
									<td class="nexura-passkey-label"><strong><?php echo esc_html( $key['label'] ); ?></strong></td>
									<td><?php echo esc_html( date_i18n( $date_fmt, (int) $key['created'] ) ); ?></td>
									<td><?php echo ! empty( $key['last_used'] ) ? esc_html( date_i18n( $date_fmt, (int) $key['last_used'] ) ) : esc_html__( 'Never', 'nexura-security' ); ?></td>
									<td style="text-align:right; white-space:nowrap;">
										<button type="button" class="button button-small nexura-passkey-rename" data-label="<?php echo esc_attr( $key['label'] ); ?>"><?php esc_html_e( 'Rename', 'nexura-security' ); ?></button>
										<button type="button" class="button button-small button-link-delete nexura-passkey-delete"><?php esc_html_e( 'Delete', 'nexura-security' ); ?></button>
									</td>
								</tr>
							<?php endforeach; ?>
						</tbody>
					</table>
				<?php endif; ?>

				<?php if ( count( $keys ) < self::MAX_PER_USER ) : ?>
					<div style="display:flex; gap:10px; align-items:center; flex-wrap:wrap;">
						<label for="nexura-passkey-label" class="screen-reader-text"><?php esc_html_e( 'Passkey name', 'nexura-security' ); ?></label>
						<input type="text" id="nexura-passkey-label" maxlength="<?php echo (int) self::MAX_LABEL_LENGTH; ?>" placeholder="<?php esc_attr_e( 'Name, e.g. My laptop', 'nexura-security' ); ?>" style="min-width:240px;" />
						<button type="button" id="nexura-passkey-add" class="button button-primary"><?php esc_html_e( 'Add a passkey', 'nexura-security' ); ?></button>
					</div>
				<?php endif; ?>
				<p id="nexura-passkeys-msg" role="alert" style="display:none; margin:12px 0 0;"></p>
			</div>
		</div>
		<?php
	}
}
