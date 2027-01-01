<?php
namespace Nexura_Security;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Class Cron
 * 
 * Handles WP-Cron scheduling for automated background scans.
 */
class Cron {
    /**
     * Since when the daily scan is overdue, or 0. Two days late means that WP-Cron does not run on this site.
     */
    public static function overdue_since() {
        $next = (int) wp_next_scheduled( 'NEXURA_daily_malware_scan' );
        return $next && $next < time() - 2 * DAY_IN_SECONDS ? $next : 0;
    }


    /**
     * Initializes the cron hooks.
     */
    public function init() {
        // Register custom cron schedules (intervals)
        add_filter( 'cron_schedules', [ $this, 'add_custom_schedules' ] );

        // FIM and GSB recurring events
        add_action( 'NEXURA_daily_fim_check', [ $this, 'run_scheduled_fim' ] );
        add_action( 'NEXURA_fim_step', [ $this, 'run_fim_step' ] );
        add_action( 'NEXURA_rescan_after_update', [ $this, 'run_rescan_after_update' ] );
        add_action( 'NEXURA_daily_gsb_check', [ $this, 'run_scheduled_gsb' ] );
        add_action( 'NEXURA_daily_malware_scan', [ $this, 'run_scheduled_malware_scan' ] );
        add_action( 'NEXURA_daily_log_cleanup', [ $this, 'run_log_cleanup' ] );

        // The background processing event that processes batches of the queue
        add_action( 'NEXURA_process_queue', [ $this, 'process_queue_batch' ] );

        add_action( 'admin_init', [ $this, 'schedule_default_crons' ] );
    }

    public function schedule_default_crons() {
        // Ensure daily schedules are active.
        // Note: First run is delayed by 1 hour to prevent timeout on activation.
        if ( ! wp_next_scheduled( 'NEXURA_daily_fim_check' ) ) {
            wp_schedule_event( time() + HOUR_IN_SECONDS, 'daily', 'NEXURA_daily_fim_check' );
        }
        if ( ! wp_next_scheduled( 'NEXURA_daily_gsb_check' ) ) {
            wp_schedule_event( time() + HOUR_IN_SECONDS, 'daily', 'NEXURA_daily_gsb_check' );
        }
        if ( ! wp_next_scheduled( 'NEXURA_daily_malware_scan' ) ) {
            // Schedule malware scan daily, but delay the first run slightly so it doesn't run exactly with FIM
            wp_schedule_event( time() + HOUR_IN_SECONDS + 1800, 'daily', 'NEXURA_daily_malware_scan' );
        }
        if ( ! wp_next_scheduled( 'NEXURA_daily_log_cleanup' ) ) {
            wp_schedule_event( time() + HOUR_IN_SECONDS + 3600, 'daily', 'NEXURA_daily_log_cleanup' );
        }
    }

    /**
     * Adds custom time intervals to WP-Cron.
     *
     * @param array $schedules
     * @return array
     */
    public function add_custom_schedules( $schedules ) {
        $schedules['two_hours'] = [
            'interval' => 2 * HOUR_IN_SECONDS,
            'display'  => __( 'Every Two Hours', 'nexura-security' )
        ];
        
        $schedules['monthly'] = [
            'interval' => 30 * DAY_IN_SECONDS,
            'display'  => __( 'Once a Month', 'nexura-security' )
        ];

        return $schedules;
    }



    /**
     * Callback to process a batch of the scan queue in the background.
     */
    public function process_queue_batch() {
        // If PHP dies on a broken file, this event continues the scan in careful mode.
        wp_clear_scheduled_hook( 'NEXURA_process_queue' );
        wp_schedule_single_event( time() + 5 * MINUTE_IN_SECONDS, 'NEXURA_process_queue' );

        $scanner = new Scanner();
        // WordPress starts background jobs at most once a minute, so use the time well.
        $deadline = microtime( true ) + Folder_Walker::safe_seconds() - 5;
        do {
            $response = $scanner->process_scan_batch();
        } while ( 'processing' === $response['status'] && microtime( true ) < $deadline );

        wp_clear_scheduled_hook( 'NEXURA_process_queue' );
        if ( $response['status'] === 'processing' ) {
            // Re-schedule this event to run immediately so it processes the next chunk
            wp_schedule_single_event( time(), 'NEXURA_process_queue' );
        } elseif ( $response['status'] === 'completed' && ! empty( $response['processed'] ) && (int) $response['processed'] > 0 ) {
            if ( class_exists( '\\Nexura_Security\\Logger' ) ) {
                Logger::log( 'Automated scheduled scan completed. Processed ' . $response['processed'] . ' files, found ' . $response['issues'] . ' issues.' );
            }
            $this->send_scan_report_email( $response );
        }
    }

    /**
     * Full scan once after an update from an older version, which could lose earlier results.
     */
    public function run_rescan_after_update() {
        $last_ping = (int) get_option( 'NEXURA_scan_last_ping', 0 );
        global $wpdb;
        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
        $waiting = (int) $wpdb->get_var( "SELECT COUNT(id) FROM {$wpdb->prefix}NEXURA_scan_queue" );
        // The old version also leaves a list that nobody works on (0 files done): that is no running scan.
        if ( $waiting > 0 && (int) get_option( 'NEXURA_scan_processed', 0 ) > 0 && time() - $last_ping < 10 * MINUTE_IN_SECONDS ) {
            wp_schedule_single_event( time() + 15 * MINUTE_IN_SECONDS, 'NEXURA_rescan_after_update' );
            return; // a scan is running right now
        }
        update_option( 'NEXURA_last_full_scan_time', 0, false );
        $scanner = new Scanner();
        $scanner->init_scan();
        wp_schedule_single_event( time(), 'NEXURA_process_queue' );
    }

    /**
     * Sends an email report after the scan is complete (Free version only).
     */
    private function send_scan_report_email( $response ) {
        if ( class_exists( '\Nexura_Security\Report_Generator' ) ) {
            \Nexura_Security\Report_Generator::generate_and_send( $response );
        }
    }

    /**
     * Callback to initialize the automated daily malware scan.
     */
    public function run_scheduled_malware_scan() {
        // Let Pro version handle its own scheduled scans
        if ( function_exists( 'nexura_is_pro' ) && nexura_is_pro() ) {
            return;
        }

        $scanner = new Scanner();
        $scanner->init_scan();
        // Start the background processing
        wp_schedule_single_event( time(), 'NEXURA_process_queue' );
    }

    /**
     * Callback to run FIM check daily.
     */
    public function run_scheduled_fim() {
        $fim     = new File_Integrity();
        $running = $fim->running();
        if ( $running && time() - (int) $running['touched'] < 10 * MINUTE_IN_SECONDS ) {
            wp_schedule_single_event( time() + 15 * MINUTE_IN_SECONDS, 'NEXURA_daily_fim_check' );
            return; // somebody is checking right now
        }
        // The first run records what the site looks like; every later run compares with it.
        $rebuild = ! $fim->has_baseline() || get_option( File_Integrity::REBUILD );
        $fim->start( $rebuild ? 'baseline' : 'check', 'cron' );
        $this->run_fim_step();
    }

    /**
     * Continues the daily file check in small steps.
     */
    public function run_fim_step() {
        $fim     = new File_Integrity();
        $running = $fim->running();
        if ( ! $running || 'cron' !== $running['source'] ) {
            return;
        }
        // If PHP dies, this event continues the check.
        wp_clear_scheduled_hook( 'NEXURA_fim_step' );
        wp_schedule_single_event( time() + 5 * MINUTE_IN_SECONDS, 'NEXURA_fim_step' );
        $response = $fim->step( Folder_Walker::safe_seconds() );
        wp_clear_scheduled_hook( 'NEXURA_fim_step' );

        if ( isset( $response['status'] ) ) {
            wp_schedule_single_event( time(), 'NEXURA_fim_step' );
            return;
        }
        if ( isset( $response['error'] ) ) {
            if ( class_exists( '\\Nexura_Security\\Logger' ) ) {
                Logger::log( 'Scheduled FIM Check error: ' . $response['error'] );
            }
            return;
        }
        if ( ! empty( $response['new'] ) ) {
            $this->report_file_changes( $response );
        }
    }

    /**
     * Tells the owner about files that changed outside a normal update.
     */
    private function report_file_changes( array $result ) {
        $changes = count( $result['added'] ) + count( $result['modified'] ) + count( $result['deleted'] );
        if ( class_exists( '\\Nexura_Security\\Logger' ) ) {
            Logger::log( 'Scheduled FIM Check found ' . $changes . ' file changes that did not come from a normal update.' );
        }

        // New or changed PHP can be an attack. Cache plugins change .htaccess and scripts all the time.
        $php   = preg_grep( '/\.php$/i', array_merge( $result['added'], $result['modified'] ) );
        $list  = '';
        $shown = 0;
        foreach ( [ 'added', 'modified', 'deleted' ] as $kind ) {
            foreach ( $result[ $kind ] as $path ) {
                if ( $shown++ < 20 ) {
                    $list .= '- ' . $kind . ': ' . str_replace( wp_normalize_path( ABSPATH ), '', $path ) . "\n";
                }
            }
        }
        if ( $changes > 20 ) {
            $list .= '... and ' . ( $changes - 20 ) . " more\n";
        }
        Alert_System::send_alert(
            'Files changed outside a normal update',
            "These files changed since the last check, and the change did not come from a WordPress update:\n\n" . $list
                . "\nIf you or your developer changed them (for example by FTP), open File Integrity and choose \"Generate Baseline\" to accept them. If not, run a malware scan.\n\n"
                . admin_url( 'admin.php?page=nexura-file-integrity' ),
            $php ? 'high' : 'medium'
        );
    }

    /**
     * Callback to run GSB check daily.
     */
    public function run_scheduled_gsb() {
        if ( ! get_option( 'NEXURA_google_api_key' ) ) {
            return; // not set up
        }
        $gsb = new Google_Safe();
        $response = $gsb->check_site();
        if ( isset($response['error']) ) {
            if ( class_exists( '\Nexura_Security\Logger' ) ) {
                Logger::log( 'Scheduled GSB Check error: ' . ( isset( $response['message'] ) ? $response['message'] : 'unknown' ) );
            }
        } elseif ( !$response['safe'] ) {
            if ( class_exists( '\Nexura_Security\Logger' ) ) {
                Logger::log( 'CRITICAL: Google Safe Browsing flagged this site as unsafe!' );
            }
            if ( ! get_transient( 'NEXURA_gsb_alert_sent' ) ) {
                set_transient( 'NEXURA_gsb_alert_sent', 1, 3 * DAY_IN_SECONDS );
                Alert_System::send_alert(
                    'Google marked this site as unsafe',
                    "Google Safe Browsing lists this site as dangerous, so browsers may warn your visitors.\n\nRun a malware scan, clean the site, then ask for a review in Google Search Console:\n" . admin_url( 'admin.php?page=nexura-malware-scan' ),
                    'critical'
                );
            }
        }
    }

    /**
     * Callback to clean up old logs based on retention policy.
     */
    public function run_log_cleanup() {
        Attack_Logger::import_firewall_log(); // before the firewall file drops its oldest entries
        $retention_days = (int) get_option( 'NEXURA_log_retention', 30 );
        if ( $retention_days === 0 ) {
            return; // 0 means keep forever
        }

        global $wpdb;
        $cutoff_date = gmdate( 'Y-m-d H:i:s', strtotime( "-{$retention_days} days" ) );

        $tables_created_at = [
            $wpdb->prefix . 'NEXURA_visitor_logs',
            $wpdb->prefix . 'NEXURA_activity_logs',
        ];

        $tables_timestamp = [
            $wpdb->prefix . 'NEXURA_attack_logs',
            $wpdb->prefix . 'NEXURA_audit_logs',
            $wpdb->prefix . 'NEXURA_recaptcha_logs',
        ];

        // Clean tables using created_at
        foreach ( $tables_created_at as $table ) {
            // Check if table exists before deleting
            // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
            if ( 0 === strcasecmp( (string) $wpdb->get_var( $wpdb->prepare( "SHOW TABLES LIKE %s", $table ) ), $table ) ) {
                // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, WordPress.DB.PreparedSQL.InterpolatedNotPrepared
                $wpdb->query( $wpdb->prepare( "DELETE FROM `{$table}` WHERE `created_at` < %s", $cutoff_date ) );
            }
        }

        // Clean tables using timestamp
        foreach ( $tables_timestamp as $table ) {
            // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
            if ( 0 === strcasecmp( (string) $wpdb->get_var( $wpdb->prepare( "SHOW TABLES LIKE %s", $table ) ), $table ) ) {
                // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, WordPress.DB.PreparedSQL.InterpolatedNotPrepared
                $wpdb->query( $wpdb->prepare( "DELETE FROM `{$table}` WHERE `timestamp` < %s", $cutoff_date ) );
            }
        }
    }
}
