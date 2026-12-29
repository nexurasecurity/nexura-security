<?php
namespace Nexura_Security;

if ( ! defined( 'ABSPATH' ) ) {
    exit;
}

/**
 * Class Anti_Spam
 * 
 * Protects WordPress comment forms, checkout forms, and login/register forms from bot submissions.
 */
class Anti_Spam {

    /**
     * Initializes anti-spam and verification hooks.
     */
    public function init() {
        // Hard block XML-RPC requests (highly targeted by botnets) if option is enabled
        if ( defined( 'XMLRPC_REQUEST' ) && XMLRPC_REQUEST && get_option( 'NEXURA_htaccess_xmlrpc', 0 ) ) {
            wp_die( 'XML-RPC is disabled on this site.', 'Access Denied', [ 'response' => 403 ] );
        }

        if ( '' === $this->get_type() ) {
            return; // No keys, or the provider is switched off: never ask for something nobody can see.
        }

        // Comment form protection
        if ( get_option( 'NEXURA_enable_comment_spam_protection', 1 ) ) {
            add_filter( 'comment_form_submit_field', [ $this, 'add_captcha_to_comment_form' ], 10, 2 );
            add_filter( 'pre_comment_on_post', [ $this, 'verify_comment_captcha' ] );
        }

        // WooCommerce Checkout Integration
        if ( class_exists( 'WooCommerce' ) && get_option( 'NEXURA_enable_woo_protection', 1 ) ) {
            add_action( 'woocommerce_review_order_before_submit', [ $this, 'add_captcha_to_woo_checkout' ] );
            add_action( 'woocommerce_checkout_process', [ $this, 'verify_woo_checkout_captcha' ] );
        }

        // Login, registration and password recovery, on wp-login.php and on the WooCommerce account page
        foreach ( [ 'login_form', 'register_form', 'lostpassword_form', 'woocommerce_login_form', 'woocommerce_lostpassword_form' ] as $form ) {
            add_action( $form, [ $this, 'add_captcha_to_login_form' ] );
        }
        add_filter( 'wp_authenticate_user', [ $this, 'verify_login_captcha' ], 20, 2 );
        add_filter( 'registration_errors', [ $this, 'verify_registration_captcha' ], 10, 3 );
        add_action( 'lostpassword_post', [ $this, 'verify_lostpassword_captcha' ] );
    }

    /**
     * The provider in use: 'turnstile', 'recaptcha', or '' when it is switched off or a key is missing.
     */
    private function get_type() {
        $type = get_option( 'NEXURA_captcha_type', 'turnstile' );
        if ( ! in_array( $type, [ 'turnstile', 'recaptcha' ], true )
            || ! get_option( 'NEXURA_captcha_site_key', '' ) || ! get_option( 'NEXURA_captcha_secret_key', '' )
            || '0' === (string) get_option( 'NEXURA_enable_' . $type, '1' ) ) {
            return '';
        }
        return $type;
    }

    /**
     * True for the forms that show our CAPTCHA. Log-in forms of other plugins cannot show it; there
     * the limit on failed attempts protects the site.
     */
    private function is_own_form( $woocommerce_field ) {
        return ( isset( $GLOBALS['pagenow'] ) && 'wp-login.php' === $GLOBALS['pagenow'] ) || isset( $_POST[ $woocommerce_field ] ); // phpcs:ignore WordPress.Security.NonceVerification.Missing
    }

    /**
     * One CAPTCHA box, together with the script that draws it.
     */
    private function get_box() {
        $type = $this->get_type();
        $this->enqueue_captcha_library( $type );
        return '<div class="nexura-captcha ' . ( 'turnstile' === $type ? 'cf-turnstile' : 'g-recaptcha' ) . '" data-sitekey="' . esc_attr( get_option( 'NEXURA_captcha_site_key', '' ) ) . '"></div>';
    }

    /**
     * Loads the provider's script. We draw the boxes ourselves, because WooCommerce replaces the
     * payment section after loading and the provider would not notice the new, empty box.
     */
    private function enqueue_captcha_library( $type ) {
        if ( wp_script_is( 'nexura-captcha', 'enqueued' ) ) {
            return;
        }
        if ( 'turnstile' === $type ) {
            $url = 'https://challenges.cloudflare.com/turnstile/v0/api.js'; // phpcs:ignore PluginCheck.CodeAnalysis.Offloading.OffloadedContent
        } else {
            // Only when the administrator chose reCAPTCHA and entered keys (opt-in).
            $url = 'https://www.google.com/recaptcha/api.js';
        }
        // phpcs:ignore PluginCheck.CodeAnalysis.EnqueuedResourceOffloading.OffloadedContent, WordPress.WP.EnqueuedResourceParameters.MissingVersion -- The provider does not accept extra parameters.
        wp_enqueue_script( 'nexura-captcha', $url . '?render=explicit&onload=nexuraCaptchaDraw', [], null, true );
        wp_add_inline_script(
            'nexura-captcha',
            "(function(){
                var boxes = [];
                function api(){ return " . ( 'turnstile' === $type ? 'window.turnstile' : 'window.grecaptcha' ) . "; }
                window.nexuraCaptchaDraw = function(){
                    if ( ! api() || ! api().render ) { return; }
                    document.querySelectorAll( '.nexura-captcha' ).forEach( function( el ){
                        if ( el.nexuraDrawn ) { return; }
                        el.nexuraDrawn = true;
                        boxes.push( { el: el, id: api().render( el, { sitekey: el.getAttribute( 'data-sitekey' ) } ) } );
                    } );
                };
                function reset(){
                    boxes = boxes.filter( function( b ){ return document.body.contains( b.el ); } );
                    boxes.forEach( function( b ){ api().reset( b.id ); } );
                }
                document.addEventListener( 'DOMContentLoaded', function(){
                    if ( ! window.jQuery ) { return; }
                    // A code can be used once, so every failed order needs a new one
                    window.jQuery( document.body ).on( 'updated_checkout', window.nexuraCaptchaDraw ).on( 'checkout_error', reset );
                } );
            })();",
            'before'
        );
    }

    /**
     * Appends Turnstile/reCAPTCHA block to the comment form submit field.
     */
    public function add_captcha_to_comment_form( $submit_field, $args ) {
        if ( is_user_logged_in() ) {
            return $submit_field;
        }

        return '<div style="margin-bottom: 15px;">' . $this->get_box() . '</div>' . $submit_field;
    }

    /**
     * Appends Turnstile/reCAPTCHA to the login, register, and lost password forms.
     */
    public function add_captcha_to_login_form() {
        echo '<div style="margin-bottom: 15px; display: flex; justify-content: center;">' . wp_kses_post( $this->get_box() ) . '</div>';
    }

    /**
     * Shared helper to verify Turnstile/reCAPTCHA token.
     *
     * @return bool True if valid, not configured, or the provider cannot be reached.
     */
    private function verify_captcha_token() {
        $type = $this->get_type();
        if ( '' === $type ) {
            return true;
        }

        $field = 'turnstile' === $type ? 'cf-turnstile-response' : 'g-recaptcha-response';
        // phpcs:ignore WordPress.Security.NonceVerification.Missing
        $token = isset( $_POST[ $field ] ) ? sanitize_text_field( wp_unslash( $_POST[ $field ] ) ) : '';
        if ( '' === $token ) {
            return false;
        }

        // Called only for the provider the administrator chose (opt-in).
        $url = 'turnstile' === $type
            ? 'https://challenges.cloudflare.com/turnstile/v0/siteverify' // phpcs:ignore PluginCheck.CodeAnalysis.Offloading.OffloadedContent
            : 'https://www.google.com/recaptcha/api/siteverify';

        $response = wp_remote_post( $url, [
            'body' => [
                'secret'   => get_option( 'NEXURA_captcha_secret_key', '' ),
                'response' => $token,
                'remoteip' => Attack_Logger::get_client_ip(),
            ],
        ] );

        // The provider is down or this server cannot reach it: customers must still be able to order.
        if ( is_wp_error( $response ) || (int) wp_remote_retrieve_response_code( $response ) >= 500 ) {
            return true;
        }

        $body = json_decode( wp_remote_retrieve_body( $response ), true );
        return ! empty( $body['success'] );
    }

    /**
     * Verifies CAPTCHA on the comment form.
     */
    public function verify_comment_captcha( $comment_post_id ) {
        if ( is_user_logged_in() ) {
            return;
        }

        if ( ! $this->verify_captcha_token() ) {
            wp_die( 
                '<strong>Nexura Security:</strong> Error verifying CAPTCHA. Please prove you are human and try again.',
                'Security Check Failed',
                [ 'response' => 403, 'back_link' => true ]
            );
        }
    }

    /**
     * Verifies CAPTCHA during WooCommerce checkout.
     */
    public function verify_woo_checkout_captcha() {
        // Some checkout templates leave out the place where the box is shown.
        if ( ! WC()->session || ! WC()->session->get( 'nexura_captcha_shown' ) ) {
            return;
        }
        // Express buttons (Apple Pay, PayPal) order through their own address, without this form.
        // phpcs:ignore WordPress.Security.NonceVerification.Recommended
        if ( isset( $_GET['wc-ajax'] ) && 'checkout' !== $_GET['wc-ajax'] ) {
            return;
        }
        if ( ! $this->verify_captcha_token() ) {
            wc_add_notice( __( 'Please confirm that you are human and place the order again.', 'nexura-security' ), 'error' );
        }
    }

    /**
     * Verifies CAPTCHA on standard login form.
     */
    public function verify_login_captcha( $user, $password ) {
        if ( defined( 'XMLRPC_REQUEST' ) || defined( 'DOING_AJAX' ) || defined( 'DOING_CRON' ) ) {
            return $user;
        }

        if ( is_wp_error( $user ) || ! $this->is_own_form( 'woocommerce-login-nonce' ) ) {
            return $user;
        }

        if ( ! $this->verify_captcha_token() ) {
            return new \WP_Error( 'captcha_failed', '<strong>Nexura Security:</strong> Human verification failed. Please check the CAPTCHA checkbox.' );
        }

        return $user;
    }

    /**
     * Verifies CAPTCHA on registration errors check.
     */
    public function verify_registration_captcha( $errors, $sanitized_user_login, $user_email ) {
        if ( $this->is_own_form( '' ) && ! $this->verify_captcha_token() ) {
            $errors->add( 'captcha_failed', '<strong>Nexura Security:</strong> Human verification failed. Please try again.' );
        }
        return $errors;
    }

    /**
     * Verifies CAPTCHA on lost password form submit.
     */
    public function verify_lostpassword_captcha( $errors = null ) {
        if ( $errors instanceof \WP_Error && $this->is_own_form( 'wc_reset_password' ) && ! $this->verify_captcha_token() ) {
            $errors->add( 'captcha_failed', '<strong>Nexura Security:</strong> Human verification failed. Please try again.' );
        }
    }

    /**
     * Renders Turnstile/reCAPTCHA for WooCommerce Checkout.
     */
    public function add_captcha_to_woo_checkout() {
        if ( WC()->session ) {
            WC()->session->set( 'nexura_captcha_shown', 1 );
        }
        echo '<div class="nexura-woo-captcha" style="margin: 20px 0; display:flex; justify-content:center;">' . wp_kses_post( $this->get_box() ) . '</div>';
    }
}
