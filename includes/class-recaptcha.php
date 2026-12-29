<?php
namespace Nexura_Security;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Class reCAPTCHA
 * 
 * Handles Google reCAPTCHA v3 verification during login and registration.
 */
class reCAPTCHA {

    /**
     * Initializes hooks.
     */
    public function init() {
        $is_enabled = get_option( 'NEXURA_recaptcha_enabled', '0' );
        if ( $is_enabled !== '1' || get_option( 'NEXURA_enable_recaptcha', '1' ) === '0' ) {
            return;
        }

        // Add reCAPTCHA script to login and registration pages
        add_action( 'login_enqueue_scripts', [ $this, 'enqueue_scripts' ] );
        add_action( 'wp_enqueue_scripts', [ $this, 'enqueue_scripts' ] ); // For frontend logins/registrations (e.g. WooCommerce)

        // Inject hidden field in forms
        add_action( 'login_form', [ $this, 'render_field' ] );
        add_action( 'register_form', [ $this, 'render_field' ] );
        add_action( 'woocommerce_login_form', [ $this, 'render_field' ] );
        add_action( 'woocommerce_register_form', [ $this, 'render_field' ] );

        // Authenticate hooks
        add_filter( 'authenticate', [ $this, 'verify_login' ], 20, 3 );
        add_filter( 'registration_errors', [ $this, 'verify_registration' ], 10, 3 );
    }

    /**
     * Enqueues the reCAPTCHA JS.
     */
    public function enqueue_scripts() {
        $site_key = get_option( 'NEXURA_recaptcha_site_key', '' );
        if ( empty( $site_key ) ) {
            return;
        }

        // google.com/recaptcha is only loaded when NEXURA_recaptcha_enabled = '1'
        // (set explicitly by the administrator). This entire class is gated in init().
        // phpcs:ignore PluginCheck.CodeAnalysis.EnqueuedResourceOffloading.OffloadedContent
        wp_enqueue_script( 'nexura-recaptcha-api', 'https://www.google.com/recaptcha/api.js?render=' . esc_attr( $site_key ), [], '3.0', true );
        
        $inline_script = "
        document.addEventListener('DOMContentLoaded', function() {
            var forms = document.querySelectorAll('form#loginform, form#registerform, form.woocommerce-form-login, form.woocommerce-form-register');
            forms.forEach(function(form) {
                form.addEventListener('submit', function(e) {
                    if ( form.querySelector('input[name=\"nexura_recaptcha_token\"]') || ! window.grecaptcha ) { return; }
                    e.preventDefault();
                    // form.submit() leaves out the button, but WooCommerce looks for its name
                    var button = e.submitter || form.querySelector('[type=submit][name]');
                    var add = function(name, value) {
                        var input = document.createElement('input');
                        input.type = 'hidden';
                        input.name = name;
                        input.value = value;
                        form.appendChild(input);
                    };
                    var send = function(token) {
                        if ( token ) { add('nexura_recaptcha_token', token); }
                        if ( button && button.name ) { add(button.name, button.value); }
                        HTMLFormElement.prototype.submit.call(form);
                    };
                    grecaptcha.ready(function() {
                        grecaptcha.execute('" . esc_js( $site_key ) . "', {action: 'submit'}).then(send, function() { send(''); });
                    });
                });
            });
        });
        ";
        wp_add_inline_script( 'nexura-recaptcha-api', $inline_script );
    }

    /**
     * Renders the hidden field manually if JS fails or as a fallback.
     */
    public function render_field() {
        // Handled dynamically via JS to avoid token expiration
        // We just output an empty div or nothing, the JS will append the input on submit.
    }

    /**
     * Verifies the token via Google API.
     */
    private function verify_token( $token, $action = 'login' ) {
        $secret_key = get_option( 'NEXURA_recaptcha_secret_key', '' );
        if ( empty( $secret_key ) ) {
            return true; // Skip if misconfigured
        }

        // google.com/recaptcha/api/siteverify is called only when the administrator has
        // enabled reCAPTCHA (NEXURA_recaptcha_enabled = '1') — 100% opt-in.
        $response = wp_remote_post( 'https://www.google.com/recaptcha/api/siteverify', [
            'body' => [
                'secret'   => $secret_key,
                'response' => $token,
                'remoteip' => Attack_Logger::get_client_ip()
            ]
        ] );

        if ( is_wp_error( $response ) || (int) wp_remote_retrieve_response_code( $response ) >= 500 ) {
            // Google unreachable (outage, firewall, DNS): do not lock the owner out of their
            // own site. Brute-force lockout and 2FA still protect the login.
            if ( class_exists( '\\Nexura_Security\\Logger' ) ) {
                Logger::log( 'reCAPTCHA check skipped: Google could not be reached.' );
            }
            return true;
        }

        $body = wp_remote_retrieve_body( $response );
        $result = json_decode( $body, true );

        if ( ! empty( $result['success'] ) && $result['success'] === true ) {
            $threshold = (float) get_option( 'NEXURA_recaptcha_threshold', '0.5' );
            $score = isset( $result['score'] ) ? (float) $result['score'] : 0;
            
            // Log the score
            global $wpdb;
            $table = $wpdb->prefix . 'NEXURA_recaptcha_logs';
            $wpdb->insert( $table, [ // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery
                'ip_address' => Attack_Logger::get_client_ip(),
                'action'     => sanitize_text_field( $action ),
                'score'      => $score,
                'timestamp'  => current_time( 'mysql' )
            ] );

            // If test mode is enabled, we never block, just return true
            $test_mode = get_option( 'NEXURA_recaptcha_test_mode', '0' );
            if ( $test_mode === '1' ) {
                return true;
            }

            if ( $score >= $threshold ) {
                return true;
            }
        }

        return false;
    }

    /**
     * Hooked into authenticate.
     */
    public function verify_login( $user, $username, $password ) {
        if ( empty( $username ) || empty( $password ) ) {
            return $user; // Not a login attempt
        }

        // Apps (WordPress mobile app, Jetpack, desktop editors) log in through XML-RPC/REST
        // and cannot show a CAPTCHA. Those paths stay protected by brute-force lockout and 2FA.
        if ( ( defined( 'XMLRPC_REQUEST' ) && XMLRPC_REQUEST ) || ( defined( 'REST_REQUEST' ) && REST_REQUEST ) ) {
            return $user;
        }

        // Only the forms our script handles; others (page builders, apps) have no token to send.
        $on_login_page = isset( $GLOBALS['pagenow'] ) && 'wp-login.php' === $GLOBALS['pagenow'];
        if ( ! $on_login_page && ! isset( $_POST['woocommerce-login-nonce'] ) ) { // phpcs:ignore WordPress.Security.NonceVerification.Missing
            return $user;
        }

        // Skip reCAPTCHA on the 2FA verification page — no token is present there (sanitize_key lowercases).
        $current_action = isset( $_GET['action'] ) ? sanitize_key( wp_unslash( $_GET['action'] ) ) : ''; // phpcs:ignore WordPress.Security.NonceVerification.Recommended
        if ( $current_action === 'nexura_2fa_verify' ) {
            return $user;
        }

        if ( $this->is_ip_allowlisted() ) {
            return $user;
        }

        if ( ! isset( $_POST['nexura_recaptcha_token'] ) ) { // phpcs:ignore WordPress.Security.NonceVerification.Missing
            return new \WP_Error( 'recaptcha_missing', __( '<strong>Error</strong>: reCAPTCHA verification failed. Please try again.', 'nexura-security' ) );
        }

        $token = sanitize_text_field( wp_unslash( $_POST['nexura_recaptcha_token'] ) ); // phpcs:ignore WordPress.Security.NonceVerification.Missing
        if ( ! $this->verify_token( $token, 'login' ) ) {
            return new \WP_Error( 'recaptcha_failed', __( '<strong>Error</strong>: reCAPTCHA verification failed (bot detected).', 'nexura-security' ) );
        }

        return $user;
    }

    /**
     * Hooked into registration_errors.
     */
    public function verify_registration( $errors, $sanitized_user_login, $user_email ) {
        if ( $this->is_ip_allowlisted() ) {
            return $errors;
        }

        if ( ! isset( $_POST['nexura_recaptcha_token'] ) ) { // phpcs:ignore WordPress.Security.NonceVerification.Missing
            $errors->add( 'recaptcha_missing', __( '<strong>Error</strong>: reCAPTCHA verification failed. Please try again.', 'nexura-security' ) );
            return $errors;
        }

        $token = sanitize_text_field( wp_unslash( $_POST['nexura_recaptcha_token'] ) ); // phpcs:ignore WordPress.Security.NonceVerification.Missing
        if ( ! $this->verify_token( $token, 'register' ) ) {
            $errors->add( 'recaptcha_failed', __( '<strong>Error</strong>: reCAPTCHA verification failed (bot detected).', 'nexura-security' ) );
        }

        return $errors;
    }

    /**
     * Checks if the current IP is allowlisted.
     */
    private function is_ip_allowlisted() {
        $allowlist = get_option( 'NEXURA_ip_allowlist', '' );
        if ( empty( $allowlist ) ) {
            return false;
        }

        $ips = explode( "\n", $allowlist );
        $client_ip = Attack_Logger::get_client_ip();

        foreach ( $ips as $ip ) {
            $ip = trim( $ip );
            if ( empty( $ip ) ) continue;

            if ( $ip === $client_ip ) {
                return true;
            }
            
            // Check IP range (e.g. 192.168.1.*) — use preg_quote to safely escape dots.
            if ( strpos( $ip, '*' ) !== false ) {
                $escaped = preg_quote( str_replace( '*', chr(0), $ip ), '/' );
                $pattern = str_replace( preg_quote( chr(0), '/' ), '.*', $escaped );
                if ( preg_match( '/^' . $pattern . '$/', $client_ip ) ) {
                    return true;
                }
            }
        }

        return false;
    }
}
