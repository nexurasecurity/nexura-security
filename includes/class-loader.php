<?php
namespace Nexura_Security;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Class Loader
 * 
 * Orchestrates the loading and initialization of all core plugin modules.
 */
class Loader {

    /**
     * Reads the settings that every page needs with one database query. WordPress otherwise
     * asks the database separately for each setting that was never saved.
     */
    private static function prime_options() {
        if ( ! function_exists( 'wp_prime_option_caches' ) ) {
            return; // before WordPress 6.4: works as before
        }
        $options = [
            '2fa_shortcode', 'brute_force_lockout', 'brute_force_max_attempts', 'captcha_site_key', 'captcha_type',
            'custom_login_slug', 'disable_app_passwords', 'disable_file_editor', 'disable_user_enum', 'disable_xmlrpc',
            'enable_idle_timeout', 'enable_magic_link', 'enable_pwned_check', 'enable_threat_intel', 'enable_waf',
            'recaptcha_enabled', 'restrict_rest_api', 'sh_enable_all', 'show_last_login', 'wc_account_menu', 'wc_integration',
        ];
        if ( function_exists( 'nexura_is_pro' ) && nexura_is_pro() ) {
            $options = array_merge( $options, [ 'enable_visitor_tracking', 'privacy_settings', 'rest_security', 'security_headers' ] );
        }
        wp_prime_option_caches( array_map( function ( $name ) {
            return 'NEXURA_' . $name;
        }, $options ) );
    }

    /**
     * Initializes the plugin components.
     */
    public function run() {
        self::prime_options();
        require_once NEXURA_PLUGIN_DIR . 'includes/class-security-score.php';
        
        // Auto-run cleanup for upgrading users once
        $db_version = get_option( 'NEXURA_db_version', '1.0.0' );
        if ( version_compare( $db_version, '1.0.12', '<' ) ) {
            global $wpdb;
            $table_scans = $wpdb->prefix . 'NEXURA_scan_results';
            // Check if table exists before running queries
            // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
            $actual_table = $wpdb->get_var( $wpdb->prepare( "SHOW TABLES LIKE %s", $table_scans ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
            if ( $actual_table && strcasecmp( $actual_table, $table_scans ) === 0 ) {
                // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, WordPress.DB.PreparedSQL.InterpolatedNotPrepared, WordPress.DB.PreparedSQL.NotPrepared, PluginCheck.Security.DirectDB.UnescapedDBParameter
                $wpdb->query( "DELETE FROM {$table_scans} WHERE file_path LIKE 'db_scan:%' AND ( pattern LIKE '%Malicious Redirect%' OR pattern LIKE '%: domain%' OR pattern LIKE '%PoetRat%' )" );
                // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, WordPress.DB.PreparedSQL.InterpolatedNotPrepared, PluginCheck.Security.DirectDB.UnescapedDBParameter
                $remaining = (int) $wpdb->get_var( "SELECT COUNT(*) FROM {$table_scans}" );
                update_option( 'NEXURA_scan_issues', $remaining, false );
                delete_transient( 'nexura_scan_counts' );
            }
            update_option( 'NEXURA_db_version', '1.0.12' );
        }

        $this->init_modules();
    }

    /**
     * Load all modules.
     */
    private function init_modules() {
        $admin = new Admin();
        if ( is_admin() ) {
            $admin->init();
            new Rate_Us_Notice(); // Show "Rate Us" notice after 14 days
        }
        // Load admin bar notification on both frontend and backend
        add_action( 'admin_bar_menu', [ $admin, 'add_admin_bar_notification' ], 999 );

        // Core engines (Always load)
        if ( file_exists( NEXURA_PLUGIN_DIR . 'includes/class-waf.php' ) ) {
            require_once NEXURA_PLUGIN_DIR . 'includes/class-waf.php';
        }
        if ( class_exists( 'Nexura_Security\WAF' ) ) {
            $waf = new WAF();
            $waf->init();
        }
        
        if ( file_exists( NEXURA_PLUGIN_DIR . 'includes/class-rest-security-free.php' ) ) {
            require_once NEXURA_PLUGIN_DIR . 'includes/class-rest-security-free.php';
        }
        if ( class_exists( 'Nexura_Security\REST_Security_Free' ) ) {
            $rest_sec_free = new REST_Security_Free();
            $rest_sec_free->init();
        }

        $probe_guard = new Probe_Guard();
        $probe_guard->init();

        if ( class_exists( 'Nexura_Security\Global_Threat_Intel' ) ) {
            $threat_intel = new Global_Threat_Intel();
        }
        if ( class_exists( 'Nexura_Security\Hardening' ) ) {
            $hardening = new Hardening();
            $hardening->apply_rules();
            add_action( 'init', [ $hardening, 'upgrade_force_ssl_rules' ] );
            if ( is_admin() ) {
                $hardening->init_hooks();
            }
        }
        if ( class_exists( 'Nexura_Security\Ghost_Admin_Protection' ) ) {
            $ghost_admin = new Ghost_Admin_Protection();
        }
        
        if ( class_exists( 'Nexura_Security\Alert_System' ) ) {
            Alert_System::init();
        }

        $cron = new Cron();
        $cron->init();

        $update_scan = new Update_Scan();
        $update_scan->init();

        $setup_guide = new Setup_Guide();
        $setup_guide->init();

        $security_headers = new Security_Headers();
        if ( method_exists( $security_headers, 'init' ) ) {
            $security_headers->init();
        }

        // Auth & Frontend Security
        $login_protection = new Login_Protection();
        $login_protection->init();
        $two_factor = new Two_Factor_Auth();
        $two_factor->init();
        $pwned_passwords = new Pwned_Passwords();
        $pwned_passwords->init();
        $anti_spam = new Anti_Spam();
        $anti_spam->init();
        $session_manager = new Session_Manager();
        $session_manager->init();
        $magic_link = new Magic_Link();
        $magic_link->init();
        $passkeys = new Passkeys();
        $passkeys->init();
        
        $recaptcha = new reCAPTCHA();
        $recaptcha->init();
        
        $login_security = new Login_Security();
        $login_security->init();
        
        if ( class_exists( 'Nexura_Security\Login_Security_Integrations' ) ) {
            $login_security_integrations = new Login_Security_Integrations();
            $login_security_integrations->init();
        }

        $audit_logger_file = plugin_dir_path( dirname( __FILE__ ) ) . 'includes/class-audit-logger.php';
        if ( file_exists( $audit_logger_file ) ) {
            require_once $audit_logger_file;
            if ( class_exists( 'Nexura_Security\Audit_Logger' ) ) {
                $audit_logger = new Audit_Logger();
                $audit_logger->init();
            }
        }

        // Admin & Background Processes Only
        if ( is_admin() || ( defined( 'DOING_CRON' ) && DOING_CRON ) || ( defined( 'REST_REQUEST' ) && REST_REQUEST ) ) {
            
            if ( file_exists( NEXURA_PLUGIN_DIR . 'includes/class-scanner.php' ) ) {
                require_once NEXURA_PLUGIN_DIR . 'includes/class-scanner.php';
            }
            if ( class_exists( 'Nexura_Security\Scanner' ) ) {
                $scanner = new Scanner();
            }
            if ( class_exists( 'Nexura_Security\Real_Time_Scan' ) ) {
                $real_time_scan = new Real_Time_Scan();
            }
            if ( class_exists( 'Nexura_Security\File_Integrity' ) ) {
                $file_integrity = new File_Integrity();
            }
            // DB_Backup is registered below (outside admin block) so REST routes always fire
            
            if ( file_exists( NEXURA_PLUGIN_DIR . 'includes/class-safe-cleanup.php' ) ) {
                require_once NEXURA_PLUGIN_DIR . 'includes/class-safe-cleanup.php';
            }
            if ( class_exists( 'Nexura_Security\Safe_Cleanup' ) ) {
                $safe_cleanup = new Safe_Cleanup();
            }

            if ( file_exists( NEXURA_PLUGIN_DIR . 'includes/class-cron-audit.php' ) ) {
                require_once NEXURA_PLUGIN_DIR . 'includes/class-cron-audit.php';
            }
            
            if ( file_exists( NEXURA_PLUGIN_DIR . 'includes/class-vulnerability-scanner.php' ) ) {
                require_once NEXURA_PLUGIN_DIR . 'includes/class-vulnerability-scanner.php';
            }
            if ( class_exists( 'Nexura_Security\Vulnerability_Scanner' ) ) {
                $vuln_scanner = new Vulnerability_Scanner();
                $vuln_scanner->init();
            }

            if ( file_exists( NEXURA_PLUGIN_DIR . 'includes/reinfection/class-reinfection-engine.php' ) ) {
                require_once NEXURA_PLUGIN_DIR . 'includes/reinfection/class-persistence-detector.php';
                require_once NEXURA_PLUGIN_DIR . 'includes/reinfection/class-file-writer-analyzer.php';
                require_once NEXURA_PLUGIN_DIR . 'includes/reinfection/class-cron-persistence-analyzer.php';
                require_once NEXURA_PLUGIN_DIR . 'includes/reinfection/class-db-persistence-analyzer.php';
                require_once NEXURA_PLUGIN_DIR . 'includes/reinfection/class-config-persistence-analyzer.php';
                require_once NEXURA_PLUGIN_DIR . 'includes/reinfection/class-reinfection-relationship.php';
                require_once NEXURA_PLUGIN_DIR . 'includes/reinfection/class-reinfection-risk.php';
                require_once NEXURA_PLUGIN_DIR . 'includes/reinfection/class-reinfection-report.php';
                require_once NEXURA_PLUGIN_DIR . 'includes/reinfection/class-reinfection-remediator.php';
                require_once NEXURA_PLUGIN_DIR . 'includes/reinfection/class-reinfection-verifier.php';
                require_once NEXURA_PLUGIN_DIR . 'includes/reinfection/class-reinfection-engine.php';
            }
            if ( class_exists( 'Nexura_Security\Reinfection_Engine' ) ) {
                $reinfection = new Reinfection_Engine();
                $reinfection->init();
            }
        }

        if ( function_exists( 'nexura_is_pro' ) && nexura_is_pro() && file_exists( NEXURA_PLUGIN_DIR . 'includes/pro/pro-init.php' ) ) {
            require_once NEXURA_PLUGIN_DIR . 'includes/pro/pro-init.php';
        }

        // REST API
        if ( class_exists( 'Nexura_Security\Rest_Controller' ) ) {
            add_action( 'rest_api_init', [ new Rest_Controller(), 'register_routes' ] );
        }

        // DB Backup — must be outside is_admin() block so REST routes register on all REST requests
        if ( class_exists( 'Nexura_Security\DB_Backup' ) ) {
            $db_backup = new DB_Backup();
            $db_backup->init();
        }
    }
}

