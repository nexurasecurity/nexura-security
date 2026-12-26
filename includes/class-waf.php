<?php
namespace Nexura_Security;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Class WAF
 * 
 * Web Application Firewall to block SQLi, XSS, RCE, LFI/RFI, and Traversal.
 */
class WAF {

    public function init() {
        add_action( 'init', [ $this, 'run_if_not_started' ], PHP_INT_MIN );
    }

    /**
     * The firewall normally starts before WordPress through auto_prepend_file. That line is written
     * when the settings are saved, and some servers ignore it. In those cases the site was shown as
     * protected while no request was checked. Start the firewall here instead: the current user is
     * known at this point, so people who may post any HTML are never stopped while editing.
     */
    public function run_if_not_started() {
        if ( class_exists( '\NEXURA_Endpoint_WAF', false ) ) {
            return;
        }
        $file = NEXURA_PLUGIN_DIR . 'nexura-waf.php';
        if ( ! file_exists( $file ) ) {
            return;
        }
        $mode    = get_option( 'NEXURA_enable_waf', 'protecting' );
        $off     = in_array( $mode, [ 'disabled', '0', 0, false, '' ], true );
        $trusted = is_user_logged_in() && ( current_user_can( 'unfiltered_html' ) || current_user_can( 'manage_options' ) );
        if ( ( $off || $trusted || wp_doing_cron() ) && ! defined( 'NEXURA_WAF_LOAD_ONLY' ) ) {
            define( 'NEXURA_WAF_LOAD_ONLY', true );
        }
        require_once $file;
    }
}
