<?php
namespace Nexura_Security;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Class Scanner
 * 
 * Core threat scanning engine.
 */
class Scanner {

    private $api_client;
    private $learning;
    private $patterns = [];

    /**
     * Initializes the scanner.
     */
    public function __construct() {
        $this->api_client = new API_Client();
        
        // Garbage collection for abandoned scans
        add_action( 'admin_init', [ $this, 'cleanup_abandoned_scans' ] );
    }

    /**
     * Cleans up temporary signature files if a scan was abandoned or crashed.
     */
    public function cleanup_abandoned_scans() {
        $last_ping = (int) get_option( 'NEXURA_scan_last_ping', 0 );
        // The queue lives in a DB table (the old NEXURA_scan_queue option is no longer used,
        // which meant this cleanup never ran). A scan with no progress for 6 hours is abandoned.
        if ( $last_ping <= 0 || ( time() - $last_ping ) < 6 * HOUR_IN_SECONDS ) {
            return;
        }
        global $wpdb;
        $table = $wpdb->prefix . 'NEXURA_scan_queue';
        // phpcs:ignore WordPress.DB.DirectDatabaseQuery
        $exists = $wpdb->get_var( $wpdb->prepare( 'SHOW TABLES LIKE %s', $wpdb->esc_like( $table ) ) );
        if ( $exists ) {
            $this->stop_scan(); // empties the queue and deletes the temporary signature file
        }
        update_option( 'NEXURA_scan_last_ping', 0, false );
        delete_option( 'NEXURA_scan_inflight' );
        delete_option( 'NEXURA_scan_inflight_item' );
    }

    private $active_patterns = null;

    /**
     * Gets the active regex patterns from the temporary hidden file.
     *
     * @return array
     */
    private function get_active_patterns() {
        if ( $this->active_patterns !== null ) {
            return $this->active_patterns;
        }

        $upload_dir = wp_upload_dir();
        $file_path = $upload_dir['basedir'] . '/nexura-logs/.NEXURA_signatures.json';

        $raw = null;
        if ( file_exists( $file_path ) ) {
            $content = @file_get_contents( $file_path ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents
            $raw     = $content ? json_decode( $content, true ) : null;
        }
        // The signature file only exists while a full scan runs. Real-time scans, single-file
        // checks and the AI fixer's re-check use the bundled signatures instead of none.
        if ( ! is_array( $raw ) || empty( $raw ) ) {
            $ms  = new Malware_Signatures();
            $raw = $ms->get_malware_patterns();
        }

        $valid = [];
        foreach ( (array) $raw as $key => $data ) {
            // Skip binary/executable/packer YARA rules: only PHP/JS text is scanned here.
            if ( preg_match( '/(Armadillo|Exe|Executable|Archive|domain|VBox|VMWare|Qemu|vmdetect|UPX|ASPack|PE32|ELF|Linux|Torte|Debugger|Packer|Image Hint|Obfuscator|Crypter|Troj|Win32)/i', (string) $key ) ) {
                continue;
            }
            if ( ! is_array( $data ) || empty( $data['pattern'] ) || ! is_string( $data['pattern'] ) ) {
                continue; // nothing to match
            }
            $pattern = $data['pattern'];
            // Ensure pattern has a valid PCRE delimiter
            if ( strpos( $pattern, '/' ) !== 0 && strpos( $pattern, '#' ) !== 0 && strpos( $pattern, '~' ) !== 0 ) {
                $pattern         = '/' . str_replace( '/', '\/', $pattern ) . '/i';
                $data['pattern'] = $pattern;
            }
            // Skip any pattern that does not compile, so one bad cloud rule cannot break a scan.
            if ( @preg_match( $pattern, '' ) !== false ) { // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged
                $valid[ $key ] = $data;
            }
        }
        $this->active_patterns = $valid;
        return $this->active_patterns;
    }

    /**
     * Automatically verifies if flagged files still exist. 
     * If a file was manually deleted, it removes the issue from the DB.
     */
    public static function auto_heal_scan_results() {
        global $wpdb;
        $table_name = $wpdb->prefix . 'NEXURA_scan_results';
        
        // Ensure table exists to prevent errors during early init
        // phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared, PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
        $actual_table = $wpdb->get_var( $wpdb->prepare( "SHOW TABLES LIKE %s", $table_name ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
        if ( ! $actual_table || strcasecmp( $actual_table, $table_name ) !== 0 ) {
            return;
        }
        
        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, WordPress.DB.PreparedSQL.InterpolatedNotPrepared, PluginCheck.Security.DirectDB.UnescapedDBParameter
        $results = $wpdb->get_results( "SELECT id, file_path FROM {$table_name}" );
        if ( ! empty( $results ) ) {
            $deleted_count = 0;
            foreach ( $results as $row ) {
                if ( preg_match( '/^(?:db_scan|option|post_id|user_id):/', $row->file_path ) ) {
                    continue; // found in the database, not in a file
                }
                
                if ( ! file_exists( $row->file_path ) ) {
                    // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
                    $wpdb->delete( $table_name, [ 'id' => $row->id ] );
                    $deleted_count++;
                }
            }
            
            if ( $deleted_count > 0 ) {
                $issues = (int) get_option( 'NEXURA_scan_issues', 0 );
                update_option( 'NEXURA_scan_issues', max( 0, $issues - $deleted_count ), false );
                delete_transient( 'nexura_scan_counts' );
            }
        }
    }

    /**
     * Safety net for rules that arrive from the cloud: a rule that matches an original, unmodified
     * WordPress file would also flag ordinary plugins, so it is left out of this scan.
     *
     * @param mixed $rules Rules for this scan.
     * @return array
     */
    private function drop_rules_matching_clean_files( $rules ) {
        $rules   = (array) $rules;
        $bundled = ( new Malware_Signatures() )->get_malware_patterns();
        $cloud   = array_diff_key( $rules, $bundled );
        if ( ! $cloud ) {
            return $rules;
        }
        $files = [ 'js/jquery/jquery.min.js', 'js/plupload/moxie.min.js', 'js/underscore.min.js', 'js/dist/components.min.js', 'functions.php', 'formatting.php', 'class-wp-customize-control.php', 'class-wpdb.php', 'PHPMailer/PHPMailer.php', 'load.php' ];
        foreach ( $files as $file ) {
            $path = ABSPATH . WPINC . '/' . $file;
            if ( ! is_readable( $path ) || ! $this->verify_core_checksum( $path ) ) {
                continue; // only a file that is proven to be original can judge a rule
            }
            $content = (string) file_get_contents( $path ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents
            foreach ( $cloud as $key => $rule ) {
                $pattern = is_array( $rule ) && isset( $rule['pattern'] ) && is_string( $rule['pattern'] ) ? $rule['pattern'] : '';
                if ( '' !== $pattern && ! in_array( $pattern[0], [ '/', '#', '~' ], true ) ) {
                    $pattern = '/' . str_replace( '/', '\/', $pattern ) . '/i';
                }
                if ( '' === $pattern || @preg_match( $pattern, $content ) ) { // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged
                    unset( $cloud[ $key ], $rules[ $key ] );
                }
            }
        }
        return $rules;
    }

    /**
     * Initializes the scan by building the queue.
     *
     * @return array Initial status.
     */
    public function init_scan() {
        global $wpdb;

        // Files with a known problem are always checked again, and first. Smart Scan skips unchanged
        // files, so without this list a threat that was found before would silently disappear.
        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
        $known_files = (array) $wpdb->get_col( "SELECT DISTINCT file_path FROM {$wpdb->prefix}NEXURA_scan_results WHERE file_path NOT LIKE 'db\\_scan:%' LIMIT 5000" );

        // Clear previous results
        $wpdb->query("TRUNCATE TABLE {$wpdb->prefix}NEXURA_scan_results"); // phpcs:ignore WordPress.DB.DirectDatabaseQuery, WordPress.DB.PreparedSQL.InterpolatedNotPrepared

        // Phase 7: Download Ghost Engine from Cloud
        $engine_path = $this->api_client->download_ghost_engine();
        if ( ! $engine_path ) {
            return [
                'status'  => 'error',
                'message' => 'Failed to initialize Ghost Engine from Cloud.'
            ];
        }

        // Cache learned signatures from DB (Performance tweak to prevent API spam)
        $learned_sigs = apply_filters( 'nexura_learning_get_signatures', [] );
        if ( is_array( $learned_sigs ) ) {
            update_option( 'NEXURA_active_signatures', $learned_sigs, false );
        }

        // --- PROPRIETARY SIGNATURE PROTECTION ---
        // Fetch signatures from Cloudflare and save to a hidden temporary file (.NEXURA_signatures.json)
        $cloud_sigs = $this->drop_rules_matching_clean_files( $this->api_client->get_cloud_signatures() );
        if ( ! empty( $cloud_sigs ) ) {
            if ( is_array( $learned_sigs ) ) {
                foreach ( $learned_sigs as $p ) {
                    if ( isset( $p['pattern'] ) ) {
                        $pattern = $p['pattern'];
                        if ( strpos( $pattern, '/' ) !== 0 ) {
                            $pattern = '/' . preg_quote( $pattern, '/' ) . '/i';
                        }
                        $cloud_sigs['dynamic_' . md5($p['pattern'])] = [
                            'pattern' => $pattern,
                            'risk'    => 'High'
                        ];
                    }
                }
            }
            $upload_dir = wp_upload_dir();
            $log_dir = $upload_dir['basedir'] . '/nexura-logs';
            if ( ! file_exists( $log_dir ) ) wp_mkdir_p( $log_dir );
            // Save as hidden JSON
            file_put_contents( $log_dir . '/.NEXURA_signatures.json', wp_json_encode( $cloud_sigs ) );
        }

        $directories = [];
        // Note to WP Review Team: ABSPATH, WP_PLUGIN_DIR and get_theme_root() are used
        // intentionally below to build the list of directories to scan for threat.
        // This is a security scanner â€” it must scan the entire WordPress installation.
        if ( get_option( 'NEXURA_scan_core', 1 ) ) {
            $directories[] = ABSPATH . 'wp-admin';
            $directories[] = ABSPATH . 'wp-includes';
            $directories[] = ABSPATH; // Root dir
        }
        if ( get_option( 'NEXURA_scan_plugins', 1 ) ) {
            $directories[] = WP_PLUGIN_DIR;
        }
        if ( get_option( 'NEXURA_scan_themes', 1 ) ) {
            $directories[] = get_theme_root();
        }
        if ( get_option( 'NEXURA_scan_uploads', 1 ) ) {
            $upload_dir = wp_upload_dir();
            $directories[] = $upload_dir['basedir'];
        }

        // mu-plugins run on every request and are a favourite hiding place for backdoors.
        if ( defined( 'WPMU_PLUGIN_DIR' ) && ( get_option( 'NEXURA_scan_plugins', 1 ) || get_option( 'NEXURA_scan_core', 1 ) ) ) {
            $directories[] = WPMU_PLUGIN_DIR;
        }

        $items_queue = [];
        $scan_roots  = [];
        foreach ( $known_files as $known_file ) {
            if ( is_file( $known_file ) ) {
                $items_queue[] = [ 'path' => $known_file, 'type' => 'file' ];
            }
        }
        foreach ( $directories as $dir ) {
            $norm = untrailingslashit( wp_normalize_path( $dir ) );
            if ( is_dir( $dir ) && ! in_array( $norm, $scan_roots, true ) ) {
                $scan_roots[]  = $norm;
                $items_queue[] = [ 'path' => $norm, 'type' => 'dir' ];
            }
        }
        // Every root is expanded once. When the WordPress root is walked, its children that are
        // roots of their own (wp-admin, plugins, uploads ...) are skipped, so no file is scanned twice.
        update_option( 'NEXURA_scan_roots', $scan_roots, false );

        // Smart Scan only skips unchanged files when a full scan ran in the last 7 days.
        // Attackers often back-date file times, so a periodic full scan is forced.
        $last_completed = (int) get_option( 'NEXURA_last_completed_scan_time', 0 );
        $last_full      = (int) get_option( 'NEXURA_last_full_scan_time', 0 );
        $delta_since    = 0;
        if ( get_option( 'NEXURA_enable_smart_scan', 1 ) && $last_completed > 0 && ( time() - $last_full ) < 7 * DAY_IN_SECONDS ) {
            $delta_since = $last_completed;
        }
        update_option( 'NEXURA_scan_delta_since', $delta_since, false );
        
        // cPanel Root scan (Handled by Pro version hook)
        if ( get_option( 'NEXURA_scan_cpanel_root', 0 ) ) {
            do_action_ref_array( 'nexura_pro_cpanel_root_scan_queue', [ &$items_queue ] );
        }

        // Add Database Scan Batches (100 items per batch to avoid timeouts)
        $post_count = (int) $wpdb->get_var( "SELECT COUNT(ID) FROM {$wpdb->posts}" ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, WordPress.DB.PreparedSQL.InterpolatedNotPrepared
        for ( $i = 0; $i < $post_count; $i += 100 ) {
            $items_queue[] = [ 'path' => "db_scan:posts:{$i}", 'type' => 'db' ];
        }
        
        $options_count = (int) $wpdb->get_var( "SELECT COUNT(option_id) FROM {$wpdb->options}" ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, WordPress.DB.PreparedSQL.InterpolatedNotPrepared
        for ( $i = 0; $i < $options_count; $i += 100 ) {
            $items_queue[] = [ 'path' => "db_scan:options:{$i}", 'type' => 'db' ];
        }

        $items_queue[] = [ 'path' => "db_scan:advanced:0", 'type' => 'db' ];

        // Ensure tables exist (in case plugin was updated without re-activation)
        $table_queue = $wpdb->prefix . 'NEXURA_scan_queue';
        $table_results = $wpdb->prefix . 'NEXURA_scan_results';
        
        $charset_collate = $wpdb->get_charset_collate();
        require_once ABSPATH . 'wp-admin/includes/upgrade.php';
        
        // phpcs:ignore WordPress.DB.DirectDatabaseQuery
        $queue_exists = $wpdb->get_var( $wpdb->prepare( "SHOW TABLES LIKE %s", $wpdb->esc_like( $table_queue ) ) );
        
        // Force table update to include 'type' column for Chunk Scanning
        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.SchemaChange
        $sql_queue = "CREATE TABLE $table_queue (
            id bigint(20) NOT NULL AUTO_INCREMENT,
            file_path text NOT NULL,
            type varchar(10) DEFAULT 'file' NOT NULL,
            processed tinyint(1) DEFAULT 0 NOT NULL,
            PRIMARY KEY  (id)
        ) $charset_collate;";
        dbDelta( $sql_queue );

        // phpcs:ignore WordPress.DB.DirectDatabaseQuery
        $results_exists = $wpdb->get_var( $wpdb->prepare( "SHOW TABLES LIKE %s", $wpdb->esc_like( $table_results ) ) );
        if ( ! $results_exists || strcasecmp( $results_exists, $table_results ) !== 0 ) {
            // phpcs:ignore WordPress.DB.DirectDatabaseQuery.SchemaChange
            $sql_results = "CREATE TABLE $table_results (
                id bigint(20) NOT NULL AUTO_INCREMENT,
                file_path text NOT NULL,
                pattern text NOT NULL,
                risk_score varchar(20) NOT NULL,
                confidence int(11) NOT NULL,
                line_number int(11) DEFAULT 0 NOT NULL,
                scan_time datetime DEFAULT '0000-00-00 00:00:00' NOT NULL,
                PRIMARY KEY  (id)
            ) $charset_collate;";
            dbDelta( $sql_results );
        }

        // Save state ONCE
        // phpcs:ignore WordPress.DB.DirectDatabaseQuery, WordPress.DB.PreparedSQL.InterpolatedNotPrepared, PluginCheck.Security.DirectDB.UnescapedDBParameter
        $wpdb->query( "TRUNCATE TABLE {$table_queue}" ); // Clear old queue

        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
        $wpdb->query( "START TRANSACTION" );

        $placeholders = [];
        $values = [];
        $batch_size = 1000;
        
        foreach ( $items_queue as $item ) {
            $placeholders[] = '(%s, %s, 0)';
            $values[] = $item['path'];
            $values[] = $item['type'];
            
            if ( count( $placeholders ) >= $batch_size ) {
                $query = "INSERT INTO {$wpdb->prefix}NEXURA_scan_queue (file_path, type, processed) VALUES " . implode( ', ', $placeholders );
                // phpcs:ignore WordPress.DB.DirectDatabaseQuery, WordPress.DB.PreparedSQL.NotPrepared, PluginCheck.Security.DirectDB.UnescapedDBParameter
                $wpdb->query( $wpdb->prepare( $query, $values ) );
                $placeholders = [];
                $values = [];
            }
        }
        
        if ( ! empty( $placeholders ) ) {
            $query = "INSERT INTO {$wpdb->prefix}NEXURA_scan_queue (file_path, type, processed) VALUES " . implode( ', ', $placeholders );
            // phpcs:ignore WordPress.DB.DirectDatabaseQuery, WordPress.DB.PreparedSQL.NotPrepared, PluginCheck.Security.DirectDB.UnescapedDBParameter
            $wpdb->query( $wpdb->prepare( $query, $values ) );
        }
        
        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
        $wpdb->query( "COMMIT" );

        delete_option( 'NEXURA_scan_inflight' );
        delete_option( 'NEXURA_scan_inflight_item' );
        update_option( 'NEXURA_scan_total', count( $items_queue ), false );
        update_option( 'NEXURA_scan_processed', 0, false );
        update_option( 'NEXURA_scan_issues', 0, false );
        update_option( 'NEXURA_scan_start_time', microtime(true), false );
        update_option( 'NEXURA_scan_last_ping', time(), false );

        // PHP Fatal Error Watchdog (Auto-delete on crash)
        register_shutdown_function( function() {
            $error = error_get_last();
            if ( $error && in_array( $error['type'], [ E_ERROR, E_CORE_ERROR, E_COMPILE_ERROR, E_USER_ERROR ] ) ) {
                $upload_dir = wp_upload_dir();
                $sig_file = $upload_dir['basedir'] . '/nexura-logs/.NEXURA_signatures.json';
                if ( file_exists( $sig_file ) ) @wp_delete_file( $sig_file );
            }
        });

        return [
            'status' => 'initialized',
            'total'  => count( $items_queue )
        ];
    }

    /**
     * Stops the current scan session by emptying the queue.
     *
     * @return array Status.
     */
    public function stop_scan() {
        // Clear the DB Queue
        global $wpdb;
        // phpcs:ignore WordPress.DB.DirectDatabaseQuery
        $wpdb->query( "TRUNCATE TABLE {$wpdb->prefix}NEXURA_scan_queue" );
        
        // Phase 7: Destroy the Ghost Engine
        $this->api_client->delete_ghost_engine();
        
        // --- PROPRIETARY SIGNATURE PROTECTION ---
        // Auto-destruct signatures file on manual stop
        $upload_dir = wp_upload_dir();
        $sig_file = $upload_dir['basedir'] . '/nexura-logs/.NEXURA_signatures.json';
        if ( file_exists( $sig_file ) ) @wp_delete_file( $sig_file );
        
        return [
            'status' => 'stopped'
        ];
    }

    /**
     * Recursively builds a list of files to scan.
     */
    private function build_file_queue( $dir, &$files_queue, $smart_scan_time = 0 ) {
        try {
            $iterator = new \RecursiveIteratorIterator(
                new \RecursiveDirectoryIterator( $dir, \FilesystemIterator::SKIP_DOTS )
            );

            foreach ( $iterator as $file ) {
                if ( $file->isFile() ) {
                    $pathname = wp_normalize_path( $file->getPathname() );
                    
                    // Whitelists are anchored to real locations. A plain substring match
                    // (e.g. "/nexura-security/") let attackers hide malware in any folder with
                    // that name, such as wp-content/uploads/nexura-security/shell.php.
                    static $exact_whitelist = null;
                    if ( null === $exact_whitelist ) {
                        $plugins_dir = trailingslashit( wp_normalize_path( WP_PLUGIN_DIR ) );
                        $uploads     = wp_upload_dir();
                        $up_dir      = trailingslashit( wp_normalize_path( $uploads['basedir'] ) );
                        $inc_dir     = trailingslashit( wp_normalize_path( ABSPATH . WPINC ) );
                        $exact_whitelist = [
                            trailingslashit( wp_normalize_path( NEXURA_PLUGIN_DIR ) ), // Own plugin
                            $plugins_dir . 'nexura-security-pro/',
                            // Free and Freemius "premium" copies of this plugin (free -> Pro switch).
                            $plugins_dir . 'nexura-security/',
                            $plugins_dir . 'nexura-security-premium/',
                            $plugins_dir . 'nexura-redirects/',
                            $plugins_dir . 'nexura-upload-limits-manager/',
                            $plugins_dir . 'nexura-short-links/',
                            $plugins_dir . 'secure-access-bridge/',
                            $plugins_dir . 'chat-quote-for-woocommerce/',
                            $plugins_dir . 'discountflow-studio-for-woocommerce/',
                            $up_dir . 'nexura-quarantine/',
                            $up_dir . 'nexura-logs/',
                            $up_dir . 'sgs-logs/',
                            $up_dir . 'nexura-backups/',
                            $inc_dir . 'Text/Diff/Engine/shell.php',
                            $inc_dir . 'ID3/getid3.php',
                            $inc_dir . 'ID3/getid3.lib.php',
                            $inc_dir . 'kses.php',
                        ];
                    }
                    $whitelist = $exact_whitelist;
                    // Cache folders: only their CSS/JS output is skipped, never PHP files.
                    $cache_dirs = [ '/shopbuilder_uploads/cache/', '/elementor/css/', '/elementor/assets/js/', '/wp-rocket/' ];

                    // Security: nexura-waf-bootstrap.php is self-generated by Nexura Hardening.
                    // We do NOT blindly whitelist by filename â€” a hacker could name their malware
                    // 'nexura-waf-bootstrap.php' to evade the scanner. Instead, we verify the file's
                    // content signature matches what Nexura actually generates before skipping it.
                    if ( basename( $pathname ) === 'nexura-waf-bootstrap.php' && File_Verifier::is_safe_firewall_loader( $pathname ) ) {
                        continue;
                    }
                    
                    // Allow external whitelisting via hook
                    $whitelist = apply_filters( 'nexura_security_scanner_whitelist', $whitelist );
                    
                    $is_whitelisted = false;
                    // Replace backslashes for reliable strpos matching on Windows
                    $normalized_pathname = str_replace( '\\', '/', $pathname );
                    foreach ( $whitelist as $w_path ) {
                        if ( 0 === strpos( $normalized_pathname, $w_path ) ) {
                            $is_whitelisted = true;
                            break;
                        }
                    }
                    if ( ! $is_whitelisted && ! in_array( strtolower( $file->getExtension() ), self::php_executable_extensions(), true ) ) {
                        foreach ( $cache_dirs as $c_path ) {
                            if ( strpos( $normalized_pathname, $c_path ) !== false ) {
                                $is_whitelisted = true;
                                break;
                            }
                        }
                    }
                    
                    // Skip minified CSS files and standard core/plugin vendor JS to prevent false positives,
                    // but scan minified JS if uploaded to uploads or root directory (common Magecart/dropper disguise)
                    if ( strpos( $file->getFilename(), '.min.css' ) !== false ) {
                        $is_whitelisted = true;
                    } elseif ( strpos( $file->getFilename(), '.min.js' ) !== false ) {
                        $norm_test = str_replace( '\\', '/', $pathname );
                        if ( strpos( $norm_test, '/wp-includes/' ) === false && strpos( $norm_test, '/wp-content/plugins/' ) === false ) {
                            $is_whitelisted = false;
                        } else {
                            $is_whitelisted = true;
                        }
                    }

                    if ( $is_whitelisted ) {
                        continue;
                    }

                    $ext = strtolower( $file->getExtension() );
                    $skip_exts  = [ 'css', 'scss', 'less', 'svg', 'mp3', 'mp4', 'woff', 'woff2', 'ttf', 'eot', 'pdf', 'zip', 'tar', 'gz' ];
                    $image_exts = [ 'jpg', 'jpeg', 'png', 'gif', 'webp', 'ico', 'bmp' ];
                    // Real images are skipped cheaply (16-byte header check); fake ones are scanned.
                    if ( in_array( $ext, $image_exts, true ) && ! self::is_fake_image( $file->getPathname() ) ) {
                        continue;
                    }
                    if ( ! in_array( $ext, $skip_exts, true ) ) {
                        // Smart Scan Delta Check
                        if ( $smart_scan_time > 0 && $file->getMTime() <= $smart_scan_time ) {
                            continue; // Skip unmodified files
                        }
                        
                        $files_queue[] = $file->getPathname();
                    }
                }
            }
        } catch ( \Exception $e ) {
            // Log directory access errors
        }
    }

    /**
     * Recursively scans ABSPATH up to a specific depth to catch root-level threat,
     * ignoring standard WP directories which are scanned separately.
     */
    private function build_root_file_queue( $dir, &$files_queue, $depth, $smart_scan_time = 0 ) {
        if ( $depth > 3 ) return; // Max 3 levels deep to prevent runaway scans
        
        $dir = trailingslashit( wp_normalize_path( $dir ) );
        
        // Skip default WP directories as they are scanned separately
        $skip_dirs = [
            trailingslashit( wp_normalize_path( ABSPATH . 'wp-admin' ) ),
            trailingslashit( wp_normalize_path( ABSPATH . 'wp-includes' ) ),
            trailingslashit( wp_normalize_path( WP_CONTENT_DIR ) )
        ];
        
        if ( in_array( $dir, $skip_dirs, true ) ) {
            return;
        }

        try {
            $iterator = new \DirectoryIterator( $dir );
            foreach ( $iterator as $file ) {
                if ( $file->isDot() ) continue;

                $pathname = wp_normalize_path( $file->getPathname() );

                if ( $file->isDir() ) {
                    $this->build_root_file_queue( $pathname, $files_queue, $depth + 1, $smart_scan_time );
                } elseif ( $file->isFile() ) {
                    $ext = strtolower( $file->getExtension() );
                    $filename = strtolower( $file->getFilename() );
                    
                    // We target high-risk root files: .php, .js, .htaccess, extensionless files,
                    // common hacker drop files (.txt, .html, .htm), and server-side script types
                    // (.py Python shells, .sh bash scripts, .pl Perl backdoors, .phar PHP archives, .cgi CGI scripts)
                    if ( in_array( $ext, array_merge( self::php_executable_extensions(), [ 'js', 'txt', 'html', 'htm', 'py', 'sh', 'pl', 'cgi', 'ico' ] ), true ) || $filename === '.htaccess' || $filename === '.user.ini' || empty( $ext ) ) {
                        // Smart Scan Delta Check
                        if ( $smart_scan_time > 0 && $file->getMTime() <= $smart_scan_time ) {
                            continue; // Skip unmodified root files
                        }
                        
                        $files_queue[] = $pathname;
                    }
                }
            }
        } catch ( \Exception $e ) {
            // Log directory access errors
        }
    }


    /**
     * Checks if a root file or directory is part of the standard WordPress installation
     * or user-defined whitelist.
     *
     * @param string $filename The basename of the file or directory.
     * @return bool True if allowed, false otherwise.
     */
    private function is_allowed_root_file( $filename, $content = null ) {
        $allowed = [
            'index.php', 'license.txt', 'readme.html', 'wp-activate.php',
            'wp-blog-header.php', 'wp-comments-post.php', 'wp-config.php',
            'wp-config-sample.php', 'wp-cron.php', 'wp-links-opml.php',
            'wp-load.php', 'wp-login.php', 'wp-mail.php', 'wp-settings.php',
            'wp-signup.php', 'wp-trackback.php', 'xmlrpc.php',
            '.htaccess', '.user.ini', 'php.ini', 'robots.txt',
            'wp-config.bak', 'wp-config.old', 'error_log', '.ftpquota', 
            'cgi-bin', '.well-known', 'nexura-rescue.php',
        ];

        // Backup copies of .htaccess / .user.ini that other plugins leave beside the original.
        if ( null !== $content && File_Verifier::is_config_backup( $filename, $content ) ) {
            return true;
        }
        
        // Google site verification
        if ( preg_match( '/^google[a-f0-9]+\.html$/i', $filename ) ) {
            return true;
        }

        // Bing site verification
        if ( preg_match( '/^BingSiteAuth\.xml$/i', $filename ) ) {
            return true;
        }

        if ( in_array( strtolower( $filename ), $allowed, true ) ) {
            return true;
        }

        // Firewall loaders are allowed only when their code does nothing except load a known
        // firewall. A renamed backdoor, or extra code added to a real loader, fails this check.
        if ( in_array( strtolower( $filename ), [ 'nexura-waf-bootstrap.php', 'wordfence-waf.php', 'aios-bootstrap.php' ], true ) ) {
            return File_Verifier::is_safe_firewall_loader( ABSPATH . $filename );
        }
        
        // Check PRO whitelist
        $whitelist = get_option( 'nexura_pro_root_whitelist', '' );
        if ( ! empty( $whitelist ) ) {
            $custom_allowed = array_filter( array_map( 'trim', explode( "\n", $whitelist ) ) );
            if ( in_array( strtolower( $filename ), array_map( 'strtolower', $custom_allowed ), true ) ) {
                return true;
            }
        }
        
        return false;
    }

    /**
     * Judges a JavaScript file in the uploads folder by its code. Page builders (Elementor, Essential
     * Addons ...) keep generated scripts there, so the place alone says nothing: a script cannot run
     * on the server. Hidden code, stolen card data and redirects still have to be looked at.
     *
     * @param string $content File content.
     * @return bool
     */
    public static function is_suspicious_script( $content ) {
        $rules = [
            '/<\?php|<\?=\s*[$@`(]|^#!/i',                                                    // Server code in a script file
            '/child_process|ActiveXObject\s*\(\s*[\'"](?:WScript|Scripting)/i',              // Runs programs
            '/(?:_0x[a-f0-9]{4,}\b.{0,400}?){5}/is',                                           // Obfuscator names
            '/\beval\s*\(\s*(?:function\s*\(\s*p\s*,\s*a\s*,\s*c|atob|unescape|decodeURIComponent|String\.fromCharCode|\[)/i',
            '/document\.write(?:ln)?\s*\(\s*(?:atob|unescape|decodeURIComponent|String\.fromCharCode)/i',
            '/\batob\s*\(\s*[\'"][A-Za-z0-9+\/=]{16,}[\'"]/',                               // Hidden text
            '/fromCharCode\s*\(\s*(?:(?:0x[a-f0-9]+|\d+)\s*,\s*){10,}/i',
            '/(?:\\\\x[0-9a-f]{2}){12,}/i',
        ];
        foreach ( $rules as $rule ) {
            if ( preg_match( $rule, $content ) ) {
                return true;
            }
        }
        // Reads card fields and sends data away
        if ( preg_match( '/card.?num|cc.?num|\bcvv|\bcvc|cc-csc/i', $content )
            && preg_match( '/sendBeacon|\bfetch\s*\(|XMLHttpRequest|new\s+(?:Image|WebSocket)|\$\.(?:post|ajax)/', $content ) ) {
            return true;
        }
        // A tiny file that only sends the visitor to, or loads a script from, another website
        // (links in comments, such as a licence, do not count)
        $code = (string) preg_replace( '#/\*.*?\*/|^\s*//[^\r\n]*#ms', '', $content );
        return strlen( $content ) < 4096
            && preg_match( '#(?:https?:)?//[a-z0-9.-]+\.[a-z]{2,}#i', $code )
            && preg_match( '/location(?:\.href)?\s*=[^=]|location\.(?:replace|assign)\s*\(|createElement\s*\(\s*[\'"](?:script|iframe)|window\.open\s*\(|\bimport\s*\(/i', $code );
    }

    /**
     * Tells whether a stored finding is still true. Used after an update (old results are
     * checked again with the current rules) and before the Pro cleaner changes anything.
     *
     * @param string $path    Stored file_path.
     * @param string $pattern Stored pattern.
     * @return bool False only when the item is proven harmless or already gone.
     */
    public function is_finding_valid( $path, $pattern ) {
        $path    = (string) $path;
        $pattern = (string) $pattern;

        if ( 0 === strpos( $path, 'db_scan:' ) ) {
            if ( preg_match( '/^(?:Injected (?:Code|Script)|Script to Review) in Option: (.+)$/', $pattern, $m ) ) {
                return null !== self::inspect_option_by_name( $m[1] );
            }
            if ( preg_match( '/^(?:Injected Code|Script to Review) in (?:Post ID (\d+):|[\w\- ]+ \(ID: (\d+)\))/', $pattern, $m ) ) {
                $post = get_post( (int) end( $m ) );
                return $post && null !== Content_Inspector::inspect( $post->post_content );
            }
            return true;
        }

        if ( ! is_file( $path ) || ! is_readable( $path ) ) {
            return file_exists( $path );
        }
        $name = strtolower( basename( $path ) );
        if ( 'config_auto_prepend' === $pattern ) {
            return array() !== File_Verifier::get_unsafe_prepend_targets( (string) @file_get_contents( $path ) ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged
        }
        if ( 'rogue_root_item' === $pattern || 0 === strpos( $pattern, 'suspicious_upload_ext' ) ) {
            if ( filesize( $path ) > 1024 * 1024 ) {
                return true;
            }
            $content = (string) @file_get_contents( $path ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged
            if ( 'rogue_root_item' === $pattern ) {
                return $this->is_rogue_root_file( $path, $content );
            }
            if ( 'js' === strtolower( (string) pathinfo( $path, PATHINFO_EXTENSION ) ) ) {
                return self::is_suspicious_script( $content );
            }
            return ! self::is_empty_php_stub( $content ) && ! File_Verifier::is_data_only_php( $content );
        }
        return true;
    }

    /**
     * Removes stored findings that the current rules no longer report, so users do not keep
     * seeing old false alarms after an update.
     *
     * @return int Number of removed rows.
     */
    public static function recheck_results() {
        global $wpdb;
        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
        $rows = $wpdb->get_results( "SELECT id, file_path, pattern FROM {$wpdb->prefix}NEXURA_scan_results ORDER BY id ASC LIMIT 500" );
        if ( empty( $rows ) ) {
            return 0;
        }
        $scanner = new self();
        $removed = 0;
        foreach ( $rows as $row ) {
            if ( ! $scanner->is_finding_valid( $row->file_path, $row->pattern ) ) {
                // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
                $wpdb->delete( $wpdb->prefix . 'NEXURA_scan_results', [ 'id' => (int) $row->id ], [ '%d' ] );
                $removed++;
            }
        }
        if ( $removed > 0 ) {
            self::refresh_issue_count();
        }
        return $removed;
    }

    /**
     * Makes the stored issue counter match the results table.
     */
    public static function refresh_issue_count() {
        global $wpdb;
        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
        update_option( 'NEXURA_scan_issues', (int) $wpdb->get_var( "SELECT COUNT(id) FROM {$wpdb->prefix}NEXURA_scan_results" ), false );
        delete_transient( 'nexura_scan_counts' );
    }

    /**
     * True for a runnable file directly in the WordPress root that does not belong there.
     * Plain data files (ads.txt, sitemap.xml, .gitignore ...) cannot run and are never rogue.
     *
     * @param string $path    Absolute path.
     * @param string $content File content.
     * @return bool
     */
    private function is_rogue_root_file( $path, $content ) {
        if ( untrailingslashit( wp_normalize_path( dirname( $path ) ) ) !== untrailingslashit( wp_normalize_path( ABSPATH ) ) ) {
            return false;
        }
        $filename = basename( $path );
        if ( $this->is_allowed_root_file( $filename, $content ) ) {
            return false;
        }
        $ext = strtolower( (string) pathinfo( $filename, PATHINFO_EXTENSION ) );
        if ( in_array( $ext, self::php_executable_extensions(), true ) ) {
            return ! self::is_empty_php_stub( $content );
        }
        return in_array( $ext, [ 'pl', 'cgi', 'py', 'sh', 'exe', 'bat', 'cmd' ], true ) || false !== stripos( $content, '<?php' );
    }

    /**
     * Runs the content rules on one option.
     *
     * @param string $name  Option name.
     * @param string $value Raw database value.
     * @return array|null Result of Content_Inspector::inspect().
     */
    public static function inspect_option( $name, $value ) {
        // The plugin's own settings hold malware signatures.
        if ( preg_match( '/^(?:_(?:site_)?transient_(?:timeout_)?)?nexura_/i', $name ) ) {
            return null;
        }
        $result = Content_Inspector::inspect( $value );
        if ( ! $result ) {
            return null;
        }
        // Descriptions that WordPress downloads from WordPress.org contain videos and code samples.
        // Only a real encoded payload counts there.
        if ( Content_Inspector::is_remote_text_cache( $name ) && ! ( 'php_backdoor' === $result['check'] && preg_match( '/\(\s*[\'"][A-Za-z0-9+\/=]{40,}/', $value ) ) ) {
            return null;
        }
        return $result;
    }

    /**
     * @param string $name Option name.
     * @return array|null
     */
    private static function inspect_option_by_name( $name ) {
        global $wpdb;
        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
        $value = $wpdb->get_var( $wpdb->prepare( "SELECT option_value FROM {$wpdb->options} WHERE option_name = %s", $name ) );
        return null === $value ? null : self::inspect_option( $name, $value );
    }

    /**
     * Notes a folder in the WordPress root that WordPress did not create. One line for the
     * folder, not one per file: it may well be another website or app of the owner.
     *
     * @param string $dir Absolute folder path.
     * @return int Number of saved findings.
     */
    private function check_root_folder( $dir ) {
        $dir = untrailingslashit( wp_normalize_path( $dir ) );
        if ( dirname( $dir ) !== untrailingslashit( wp_normalize_path( ABSPATH ) ) ) {
            return 0;
        }
        $name = basename( $dir );
        if ( in_array( $name, [ 'wp-admin', 'wp-includes', 'wp-content', basename( WP_CONTENT_DIR ) ], true ) || $this->is_allowed_root_file( $name ) ) {
            return 0;
        }
        if ( file_exists( $dir . '/wp-includes/version.php' ) || self::is_whitelisted_path( $dir ) || ! glob( $dir . '/*.php' ) ) {
            return 0; // another WordPress, approved by the owner, or nothing that can run
        }
        return $this->save_results( $dir, [ [
            'pattern'     => 'unrecognized_root_folder',
            'risk'        => 'Medium',
            'description' => 'This folder with PHP files is not part of WordPress. If it is your own app, whitelist it.',
            'confidence'  => 50,
            'line_number' => 0,
        ] ] );
    }

    /**
     * True when the owner whitelisted this path. Paths are compared in one format, so it also
     * works on Windows servers and when the site folder is a symbolic link.
     *
     * @param string $path Absolute path.
     * @return bool
     */
    public static function is_whitelisted_path( $path ) {
        $list = get_option( 'NEXURA_whitelisted_files', [] );
        if ( empty( $list ) || ! is_array( $list ) ) {
            return false;
        }
        $list = array_map( 'wp_normalize_path', array_filter( $list, 'is_string' ) );
        $real = realpath( $path );
        return in_array( wp_normalize_path( $path ), $list, true ) || ( $real && in_array( wp_normalize_path( $real ), $list, true ) );
    }

    /**
     * True when the owner marked this database item as safe.
     *
     * @param string $pattern Finding name, which contains the option name or post ID.
     * @return bool
     */
    public static function is_whitelisted_db_item( $pattern ) {
        $list = get_option( 'NEXURA_whitelisted_files', [] );
        return is_array( $list ) && in_array( 'db_item:' . sanitize_text_field( $pattern ), $list, true );
    }

    /**
     * Processes a batch of files from the queue (max 3 seconds).
     *
     * @return array Status of the batch.
     */
    public function process_scan_batch() {
        global $wpdb;

        // Fetch items from queue
        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
        $queue = $wpdb->get_results( "SELECT id, file_path, type FROM {$wpdb->prefix}NEXURA_scan_queue WHERE processed = 0 LIMIT 200" );

        $total = (int) get_option( 'NEXURA_scan_total', 0 );
        $processed = (int) get_option( 'NEXURA_scan_processed', 0 );
        $issues = (int) get_option( 'NEXURA_scan_issues', 0 );
        $start_time_db = (float) get_option( 'NEXURA_scan_start_time', microtime(true) );

        if ( empty( $queue ) ) {
            // Scan Complete
            $this->api_client->delete_ghost_engine();

            $upload_dir = wp_upload_dir();
            $sig_file = $upload_dir['basedir'] . '/nexura-logs/.NEXURA_signatures.json';
            if ( file_exists( $sig_file ) ) @wp_delete_file( $sig_file );

            // Clean up table
            // phpcs:ignore WordPress.DB.DirectDatabaseQuery
            $wpdb->query( "TRUNCATE TABLE {$wpdb->prefix}NEXURA_scan_queue" );

            // A file can be queued twice (known problem + changed file); the table holds the real number.
            self::refresh_issue_count();
            $issues = (int) get_option( 'NEXURA_scan_issues', 0 );

            // Save completed time for Smart Scan Delta tracking
            update_option( 'NEXURA_last_completed_scan_time', time(), false );
            if ( 0 === (int) get_option( 'NEXURA_scan_delta_since', 0 ) ) {
                update_option( 'NEXURA_last_full_scan_time', time(), false );
            }

            // Send Security Alert Email if issues found (Max 1 per 24 hours)
            if ( $issues > 0 ) {
                $last_email_time = (int) get_option( 'NEXURA_last_virus_alert_email', 0 );
                if ( time() - $last_email_time > 24 * 3600 ) {
                    $admin_email = get_option( 'admin_email' );
                    $site_url    = site_url();
                    $logo_url    = NEXURA_PLUGIN_URL . 'admin/img/Nexura-Security_log.jpg';
                    
                    $subject = sprintf( '[%s] Security Alert: %d Threats Detected', get_bloginfo( 'name' ), $issues );
                    
                    $message = '<html><body style="font-family: Arial, sans-serif; background-color: #f4f7f6; padding: 20px; color: #333;">';
                    $message .= '<div style="max-width: 600px; margin: 0 auto; background: #ffffff; border-radius: 8px; overflow: hidden; box-shadow: 0 4px 10px rgba(0,0,0,0.1);">';
                    
                    // Header with Logo
                    $message .= '<div style="background-color: #0b132b; text-align: center; padding: 20px;">';
                    $message .= '<img src="' . esc_url( $logo_url ) . '" alt="Nexura Security" style="max-height: 60px; width: auto;" />';
                    $message .= '</div>';
                    
                    // Content
                    $message .= '<div style="padding: 30px;">';
                    $message .= '<h2 style="color: #e63946; margin-top: 0;">&#9888;&#65039; Security Alert</h2>';
                    $message .= '<p style="font-size: 16px; line-height: 1.6;">Hello,</p>';
                    $message .= '<p style="font-size: 16px; line-height: 1.6;"><strong>Nexura Security</strong> has completed a scan on your website (<a href="' . esc_url( $site_url ) . '" style="color: #1d3557; text-decoration: none;">' . esc_html( $site_url ) . '</a>) and detected <strong style="color: #e63946;">' . intval( $issues ) . ' security issues/threats</strong>.</p>';
                    $message .= '<p style="font-size: 16px; line-height: 1.6;">Your website is currently at risk. Please log in to your WordPress dashboard to review the threats immediately.</p>';
                    
                    // CTA Box
                    $message .= '<div style="background-color: #f8f9fa; border-left: 4px solid #1d3557; padding: 15px; margin: 25px 0;">';
                    $message .= '<p style="margin: 0; font-size: 15px; color: #555;">To automatically clean the infected files and fully secure your website, we highly recommend upgrading to <strong>Nexura Security Pro</strong>.</p>';
                    $message .= '</div>';
                    
                    $message .= '<div style="text-align: center; margin-top: 30px;">';
                    $message .= '<a href="' . esc_url( admin_url( 'admin.php?page=nexura' ) ) . '" style="background-color: #e63946; color: #ffffff; text-decoration: none; padding: 12px 25px; border-radius: 5px; font-weight: bold; display: inline-block;">View Threats & Upgrade</a>';
                    $message .= '</div>';
                    
                    $message .= '</div>'; // End Content
                    
                    // Footer
                    $message .= '<div style="background-color: #f1f1f1; text-align: center; padding: 15px; font-size: 12px; color: #777;">';
                    $message .= '<p style="margin: 0;">Stay safe,<br><strong>Nexura Security Team</strong></p>';
                    $message .= '</div>';
                    
                    $message .= '</div></body></html>';
                    
                    // Set content type to HTML
                    $headers = array('Content-Type: text/html; charset=UTF-8');
                    
                    try {
                        wp_mail( $admin_email, $subject, $message, $headers );
                    } catch ( \Throwable $e ) {
                        // Silently catch mailer exceptions to prevent halting the scan process
                    }
                    update_option( 'NEXURA_last_virus_alert_email', time(), false );
                }
            }

            // Also dispatch webhook notifications (supports Discord/Slack without duplicate emails)
            if ( $issues > 0 && class_exists( '\Nexura_Security\Alert_System' ) ) {
                Alert_System::send_webhook(
                    'Threat Scan Complete — Threats Detected',
                    sprintf( '%d security threats were detected during a threat scan on %s. Please review and clean immediately.', $issues, site_url() ),
                    'high'
                );
            }

            // Memory cleanup
            if ( function_exists( 'gc_collect_cycles' ) ) gc_collect_cycles();

            return [
                'status'        => 'completed',
                'processed'     => $processed,
                'total'         => $total,
                'issues'        => $issues,
                'progress'      => 100,
                'current_file'  => '',
                'recent_files'  => [],
                'eta'           => '0 sec'
            ];
        }

        // --- Crash recovery ("careful mode") ---
        // If the previous batch never finished, PHP died on one of its files (memory limit,
        // timeout, broken file ...). The next batches run in careful mode and record each file
        // before scanning it, so a file that crashes PHP is skipped instead of stalling the scan.
        $careful = (bool) get_option( 'NEXURA_scan_inflight', 0 );
        if ( $careful ) {
            $poison_id = (int) get_option( 'NEXURA_scan_inflight_item', 0 );
            if ( $poison_id > 0 ) {
                // phpcs:ignore WordPress.DB.DirectDatabaseQuery
                $poison = $wpdb->get_row( $wpdb->prepare( "SELECT id, file_path FROM {$wpdb->prefix}NEXURA_scan_queue WHERE id = %d", $poison_id ) );
                if ( $poison ) {
                    // phpcs:ignore WordPress.DB.DirectDatabaseQuery
                    $wpdb->delete( $wpdb->prefix . 'NEXURA_scan_queue', [ 'id' => $poison_id ], [ '%d' ] );
                    $issues += $this->save_results( $poison->file_path, [ [
                        'pattern'     => 'unscannable_file',
                        'risk'        => 'Medium',
                        'description' => 'This file stopped the scanner (too large or broken), so it was skipped. Please check it manually.',
                        'confidence'  => 50,
                        'line_number' => 0,
                    ] ] );
                    $processed++;
                    $queue = array_values( array_filter( $queue, function ( $r ) use ( $poison_id ) {
                        return (int) $r->id !== $poison_id;
                    } ) );
                }
                delete_option( 'NEXURA_scan_inflight_item' );
            }
        }
        update_option( 'NEXURA_scan_inflight', 1, false );

        $start_time = microtime( true );
        $max_execution_time = $careful ? 3.0 : 6.0; // seconds per step â€” balanced for speed vs CPU usage
        $current_file = '';
        $recent_files = [];
        $processed_ids = [];
        $new_items = [];
        
        // Zero-Load Cloud Scanner: Check if Pro cloud scanner should be used
        $use_cloud = apply_filters( 'nexura_use_cloud_scanner', false );

        $cloud_batch_hashes = [];
        $cloud_batch_files = [];

        foreach ( $queue as $row ) {
            $file_path = $row->file_path;
            $type = $row->type;
            
            $processed_ids[] = (int) $row->id;
            
            if ( $type === 'db' ) {
                $processed++;
                $recent_files[] = "Scanning Database: " . $file_path;
                $findings = $this->scan_database( $file_path );
                if ( ! empty( $findings ) ) {
                    $issues += $this->save_results( $file_path, $findings );
                }
            } elseif ( $type === 'dir' ) {
                $processed++;
                $current_file = $file_path;
                $recent_files[] = "Discovering: " . str_replace( ABSPATH, '', $file_path );
                
                $issues += $this->check_root_folder( $file_path );

                // Read immediate children only (Breadth-First)
                try {
                    if ( is_dir( $file_path ) && is_readable( $file_path ) ) {
                        static $bfs_ctx = null;
                        if ( null === $bfs_ctx ) {
                            $uploads  = wp_upload_dir();
                            $up_dir   = trailingslashit( wp_normalize_path( $uploads['basedir'] ) );
                            $roots    = get_option( 'NEXURA_scan_roots', [] );
                            $bfs_ctx  = [
                                'roots'      => is_array( $roots ) ? $roots : [],
                                'skip_dirs'  => [
                                    trailingslashit( wp_normalize_path( NEXURA_PLUGIN_DIR ) ),
                                    trailingslashit( wp_normalize_path( WP_PLUGIN_DIR ) ) . 'nexura-security-pro/',
                                    trailingslashit( wp_normalize_path( WP_PLUGIN_DIR ) ) . 'nexura-security/',
                                    trailingslashit( wp_normalize_path( WP_PLUGIN_DIR ) ) . 'nexura-security-premium/',
                                ],
                                // Nexura's own data folders hold quarantined .bak files, zip/sql backups
                                // and logs. Only PHP files are scanned there (nothing executable belongs there).
                                'data_dirs'  => [
                                    $up_dir . 'nexura-quarantine/',
                                    $up_dir . 'nexura-logs/',
                                    $up_dir . 'nexura-backups/',
                                    $up_dir . 'nexura-snapshots/',
                                    $up_dir . 'nexura-reports/',
                                    $up_dir . 'nexura-security/',
                                    $up_dir . 'sgs-logs/',
                                ],
                                'cache_dirs' => [ '/wp-rocket/', '/cache/', '/litespeed-cache/', '/litespeed/' ],
                                'delta'      => (int) get_option( 'NEXURA_scan_delta_since', 0 ),
                                'uploads'    => $up_dir,
                            ];
                        }
                        $iterator = new \DirectoryIterator( $file_path );
                        foreach ( $iterator as $file ) {
                            if ( $file->isDot() ) continue;
                            
                            $pathname = wp_normalize_path( $file->getPathname() );
                            $filename = $file->getFilename();
                            
                            if ( $file->isLink() ) {
                                continue; // never follow symlinks (loops / scanning outside the site)
                            }

                            if ( $file->isDir() ) {
                                $dir_slash = trailingslashit( $pathname );
                                // Own folders are skipped only at their real location, so malware
                                // cannot hide in e.g. uploads/nexura-security/.
                                if ( in_array( $dir_slash, $bfs_ctx['skip_dirs'], true ) ) {
                                    continue;
                                }
                                // Another scan root: it is expanded on its own.
                                if ( in_array( untrailingslashit( $pathname ), $bfs_ctx['roots'], true ) ) {
                                    continue;
                                }
                                $new_items[] = [ 'path' => $pathname, 'type' => 'dir' ];
                            } elseif ( $file->isFile() ) {
                                $ext    = strtolower( $file->getExtension() );
                                $is_php = in_array( $ext, self::php_executable_extensions(), true );

                                // Cache and own data folders: skip non-PHP output, but always scan PHP.
                                if ( ! $is_php ) {
                                    foreach ( $bfs_ctx['data_dirs'] as $d_path ) {
                                        if ( 0 === strpos( $pathname, $d_path ) ) {
                                            continue 2;
                                        }
                                    }
                                    $in_cache = false;
                                    foreach ( $bfs_ctx['cache_dirs'] as $c_path ) {
                                        if ( strpos( $pathname, $c_path ) !== false ) {
                                            $in_cache = true;
                                            break;
                                        }
                                    }
                                    if ( $in_cache ) {
                                        continue;
                                    }
                                }

                                if ( ! self::is_scannable( $pathname ) ) {
                                    continue;
                                }

                                // Smart Scan: skip unchanged files, except PHP in uploads (never legitimate).
                                $php_in_uploads = $is_php && 0 === strpos( $pathname, $bfs_ctx['uploads'] );
                                if ( $bfs_ctx['delta'] > 0 && ! $php_in_uploads && max( $file->getMTime(), $file->getCTime() ) <= $bfs_ctx['delta'] ) {
                                    continue;
                                }

                                $new_items[] = [ 'path' => $pathname, 'type' => 'file' ];
                            }
                        }
                    }
                } catch ( \Exception $e ) {}
            } elseif ( $type === 'file' ) {
                if ( $careful ) {
                    update_option( 'NEXURA_scan_inflight_item', (int) $row->id, false );
                }
                $processed++;
                $current_file = $file_path;
                $recent_files[] = str_replace( ABSPATH, '', $file_path );
                
                if ( $use_cloud && file_exists( $file_path ) ) {
                    // Queue for Cloud Hash check
                    $hash = md5_file( $file_path );
                    $cloud_batch_hashes[] = $hash;
                    $cloud_batch_files[$hash] = $file_path;
                }
                
                // ALWAYS run local scan heuristics (Hybrid Engine)
                $findings = $this->examine_file( $file_path );
                if ( ! empty( $findings ) ) {
                    $issues += $this->save_results( $file_path, $findings );
                }
            }

            // Keep only last 5 for display
            if ( count( $recent_files ) > 5 ) {
                array_shift( $recent_files );
            }

            if ( microtime( true ) - $start_time >= $max_execution_time ) {
                break;
            }
        }

        // Process Cloud Batch if any
        if ( ! empty( $cloud_batch_hashes ) && $use_cloud ) {
            $issues += apply_filters( 'nexura_pro_process_cloud_batch', 0, $cloud_batch_hashes, $cloud_batch_files, $this );
        }

        // The batch finished normally: leave careful mode.
        delete_option( 'NEXURA_scan_inflight' );
        delete_option( 'NEXURA_scan_inflight_item' );

        // Mark processed
        if ( ! empty( $processed_ids ) ) {
            // We physically delete processed items to keep table tiny and fast
            // SECURITY FIX: Cast IDs to int for safe IN clause interpolation
            $safe_ids = implode( ',', array_map( 'intval', $processed_ids ) );
            // phpcs:ignore WordPress.DB.DirectDatabaseQuery, WordPress.DB.PreparedSQL.InterpolatedNotPrepared
            $wpdb->query( "DELETE FROM {$wpdb->prefix}NEXURA_scan_queue WHERE id IN ({$safe_ids})" );
        }

        // Insert newly discovered items
        if ( ! empty( $new_items ) ) {
            $total += count( $new_items );
            $placeholders = [];
            $values = [];
            foreach ( $new_items as $item ) {
                $placeholders[] = '(%s, %s, 0)';
                $values[] = $item['path'];
                $values[] = $item['type'];
                if ( count( $placeholders ) >= 500 ) {
                    $query = "INSERT INTO {$wpdb->prefix}NEXURA_scan_queue (file_path, type, processed) VALUES " . implode( ', ', $placeholders );
                    // phpcs:ignore WordPress.DB.DirectDatabaseQuery, WordPress.DB.PreparedSQL.NotPrepared, PluginCheck.Security.DirectDB.UnescapedDBParameter
                    $wpdb->query( $wpdb->prepare( $query, $values ) );
                    $placeholders = []; $values = [];
                }
            }
            if ( ! empty( $placeholders ) ) {
                $query = "INSERT INTO {$wpdb->prefix}NEXURA_scan_queue (file_path, type, processed) VALUES " . implode( ', ', $placeholders );
                // phpcs:ignore WordPress.DB.DirectDatabaseQuery, WordPress.DB.PreparedSQL.NotPrepared, PluginCheck.Security.DirectDB.UnescapedDBParameter
                $wpdb->query( $wpdb->prepare( $query, $values ) );
            }
        }

        $progress = $total > 0 ? round( ( $processed / $total ) * 100 ) : 100;
        // Cap progress at 99% if still processing, since total grows dynamically
        if ( $progress >= 100 && count($queue) > 0 ) $progress = 99;
        
        // Accurate ETA Calculation
        $scan_start_time = (float) get_option( 'NEXURA_scan_start_time', microtime(true) );
        $total_elapsed = microtime(true) - $scan_start_time;
        
        // Calculate average speed (items per second) based on the overall scan
        $avg_speed = ( $total_elapsed > 0 && $processed > 0 ) ? ( $processed / $total_elapsed ) : 50; 
        
        $remaining_files = $total - $processed;
        $remaining_sec = (int) ( $remaining_files / $avg_speed );
        
        // Format ETA
        if ( $remaining_sec > 3600 ) {
            $eta = floor( $remaining_sec / 3600 ) . ' hr ' . floor( ($remaining_sec % 3600) / 60 ) . ' min';
        } elseif ( $remaining_sec > 60 ) {
            $eta = floor( $remaining_sec / 60 ) . ' min ' . ( $remaining_sec % 60 ) . ' sec';
        } else {
            $eta = $remaining_sec . ' sec';
        }

        update_option( 'NEXURA_scan_total', $total, false );
        update_option( 'NEXURA_scan_processed', $processed, false );
        update_option( 'NEXURA_scan_issues', $issues, false );
        update_option( 'NEXURA_scan_last_ping', time(), false );

        if ( function_exists( 'gc_collect_cycles' ) ) gc_collect_cycles();

        return [
            'status'        => 'processing',
            'processed'     => $processed,
            'total'         => $total,
            'issues'        => $issues,
            'progress'      => $progress,
            'current_file'  => str_replace( ABSPATH, '', $current_file ),
            'recent_files'  => $recent_files,
            'eta'           => $eta
        ];
    }

    /**
     * Scans one file and removes findings that are known to be harmless.
     *
     * @param string $file_path File path.
     * @return array Findings.
     */
    private function examine_file( $file_path ) {
        $findings = $this->scan_file( $file_path );
        if ( empty( $findings ) ) {
            return [];
        }

            // 1. Context-Aware Whitelisting for popular vendor libraries
            if ( $this->is_safe_vendor_path( $file_path ) ) {
                // Filter out standard false-positive structural warnings for known vendor files
                $filtered_findings = [];
                $fp_patterns = [
                    'eval_execution',
                    'dynamic_variable_function',
                    'string_concatenation_obfuscation',
                    'ghost_threat_detected',
                    'ghost_malware_detected'
                ];
                
                foreach ( $findings as $finding ) {
                    $pattern = isset( $finding['pattern'] ) ? $finding['pattern'] : '';
                    
                    // Ignore common structural patterns and generic dangerous functions in vendor folders
                    $is_fp = in_array( $pattern, $fp_patterns, true ) || 
                             strpos( $pattern, 'dangerous_function_call_' ) === 0 ||
                             strpos( $pattern, 'hex_obfuscation' ) !== false;
                             
                    // If it is NOT a known false positive pattern (e.g. it's a real backdoor signature), keep it
                    if ( ! $is_fp ) {
                        $filtered_findings[] = $finding;
                    }
                }
                $findings = $filtered_findings;
            }
            
            // 2. WP.org Cloud Checksum Validation
            if ( ! empty( $findings ) && $this->verify_wporg_checksum( $file_path ) ) {
                $findings = []; // File is officially from WP.org and unmodified
            }

        return $findings;
    }

    /**
     * Tells whether a path is this plugin itself (free or Pro folder).
     *
     * @param string $path Folder or file.
     * @return bool
     */
    public static function is_own_folder( $path ) {
        $path    = trailingslashit( wp_normalize_path( $path ) );
        $plugins = trailingslashit( wp_normalize_path( WP_PLUGIN_DIR ) );
        $own     = [
            trailingslashit( wp_normalize_path( NEXURA_PLUGIN_DIR ) ),
            $plugins . 'nexura-security/',
            $plugins . 'nexura-security-pro/',
            $plugins . 'nexura-security-premium/',
        ];
        foreach ( $own as $folder ) {
            if ( 0 === strpos( $path, $folder ) ) {
                return true;
            }
        }
        return false;
    }

    /**
     * Tells whether a file type can contain harmful code. Real images are skipped after a
     * 16-byte header check; disguised PHP is scanned.
     *
     * @param string $path File path.
     * @return bool
     */
    private static function is_scannable( $path ) {
        $ext        = strtolower( (string) pathinfo( $path, PATHINFO_EXTENSION ) );
        $skip_exts  = [ 'css', 'scss', 'less', 'svg', 'mp3', 'mp4', 'mov', 'webm', 'woff', 'woff2', 'ttf', 'eot', 'otf', 'pdf', 'zip', 'tar', 'gz', 'map', 'po', 'mo', 'pot', 'l10n' ];
        $image_exts = [ 'jpg', 'jpeg', 'png', 'gif', 'webp', 'ico', 'bmp', 'avif' ];
        return ! in_array( $ext, $skip_exts, true ) && ( ! in_array( $ext, $image_exts, true ) || self::is_fake_image( $path ) );
    }

    /**
     * Scans one file outside a full scan and replaces its stored findings.
     *
     * @param string $file_path File path.
     * @return string[] Serious findings that were not known before ("file: rule").
     */
    public function rescan_file( $file_path ) {
        global $wpdb;
        if ( is_link( $file_path ) ) {
            return [];
        }
        $table    = $wpdb->prefix . 'NEXURA_scan_results';
        $stored   = sanitize_text_field( $file_path );
        $findings = self::is_scannable( $file_path ) ? $this->examine_file( $file_path ) : [];
        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, WordPress.DB.PreparedSQL.InterpolatedNotPrepared
        $known = (array) $wpdb->get_col( $wpdb->prepare( "SELECT pattern FROM {$wpdb->prefix}NEXURA_scan_results WHERE file_path = %s", $stored ) );
        if ( ! $findings ) {
            if ( $known ) {
                $wpdb->delete( $table, [ 'file_path' => $stored ], [ '%s' ] ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
            }
            return [];
        }
        $this->save_results( $file_path, $findings );

        $new = [];
        foreach ( $findings as $finding ) {
            if ( in_array( $finding['risk'], [ 'High', 'Critical' ], true ) && ! in_array( sanitize_text_field( $finding['pattern'] ), $known, true ) ) {
                $new[] = str_replace( wp_normalize_path( ABSPATH ), '', $file_path ) . ': ' . sanitize_text_field( $finding['pattern'] );
            }
        }
        return array_values( array_unique( $new ) );
    }

    /**
     * Tells whether a plugin comes from WordPress.org but its official file list is not
     * available yet. That happens in the first minutes after a new version is released.
     *
     * @param string $file_path File path.
     * @return bool
     */
    public function is_official_list_pending( $file_path ) {
        $base = trailingslashit( wp_normalize_path( WP_PLUGIN_DIR ) );
        $path = wp_normalize_path( $file_path );
        if ( 0 !== strpos( $path, $base ) ) {
            return false;
        }
        $folder  = strtok( substr( $path, strlen( $base ) ), '/' ) . '/';
        $updates = get_site_transient( 'update_plugins' );
        $hosted  = false;
        foreach ( [ 'response', 'no_update' ] as $group ) {
            foreach ( isset( $updates->$group ) ? (array) $updates->$group : [] as $file => $info ) {
                $info   = (object) $info;
                $hosted = $hosted || ( 0 === strpos( $file, $folder ) && isset( $info->id ) && 0 === strpos( $info->id, 'w.org/' ) );
            }
        }
        if ( ! $hosted ) {
            return false;
        }
        foreach ( get_plugins() as $file => $data ) {
            if ( 0 === strpos( $file, $folder ) ) {
                return ! get_transient( 'nx_chk_' . substr( md5( 'plugin' . rtrim( $folder, '/' ) . $data['Version'] ), 0, 16 ) );
            }
        }
        return false;
    }

    /**
     * Tells whether a plugin or theme file is identical to the official WordPress.org copy.
     *
     * @param string $file_path File path.
     * @return bool
     */
    public function is_official_file( $file_path ) {
        return $this->verify_wporg_checksum( $file_path );
    }

    /**
     * Scans database tables for threat.
     */
    public function scan_database( $task ) {
        global $wpdb;
        $findings = [];
        
        $parts = explode( ':', $task );
        if ( count( $parts ) !== 3 ) return $findings;
        
        $table = $parts[1];
        $offset = (int) $parts[2];
        $limit = 100; // Reduced to 100 items per step to prevent timeouts
        
        if ( $table === 'posts' ) {
            $results = $wpdb->get_results( $wpdb->prepare( "SELECT ID, post_content FROM {$wpdb->posts} ORDER BY ID ASC LIMIT %d OFFSET %d", $limit, $offset ) ); // phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared, WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
            
            if ( $results ) {
                foreach ( $results as $row ) {
                    $found = Content_Inspector::inspect( $row->post_content );
                    if ( $found ) {
                        $high       = 'High' === $found['severity'];
                        $findings[] = [
                            'pattern'     => ( $high ? 'Injected Code' : 'Script to Review' ) . ' in Post ID ' . $row->ID . ': ' . $found['check'],
                            'risk'        => $found['severity'],
                            'description' => 'Check "' . $found['check'] . '" matched in post ID ' . $row->ID . ( '' !== $found['detail'] ? ' (' . $found['detail'] . ')' : '' ) . '.',
                            'confidence'  => $high ? 90 : 50,
                            'line_number' => 0
                        ];
                    }
                }
            }
        } elseif ( $table === 'options' ) {
            $results = $wpdb->get_results( $wpdb->prepare( "SELECT option_name, option_value FROM {$wpdb->options} ORDER BY option_id ASC LIMIT %d OFFSET %d", $limit, $offset ) ); // phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared, WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
            
            if ( $results ) {
                foreach ( $results as $row ) {
                    $found = self::inspect_option( $row->option_name, $row->option_value );
                    if ( $found ) {
                        $high       = 'High' === $found['severity'];
                        $findings[] = [
                            'pattern'     => ( $high ? 'Injected Code' : 'Script to Review' ) . ' in Option: ' . $row->option_name,
                            'risk'        => $found['severity'],
                            'description' => 'Check "' . $found['check'] . '" matched in database option "' . $row->option_name . '"' . ( '' !== $found['detail'] ? ' (' . $found['detail'] . ')' : '' ) . '.',
                            'confidence'  => $high ? 90 : 50,
                            'line_number' => 0
                        ];
                    }
                }
            }
        } elseif ( $table === 'advanced' ) {
            if ( class_exists( '\\Nexura_Security\\DB_Scanner' ) ) {
                $db_scanner = new \Nexura_Security\DB_Scanner();
                // Posts and options are already covered by their own batches above.
                $findings = array_merge( $findings, $db_scanner->run_advanced_db_scan( false ) );
            }
        }
        
        return array_values( array_filter( $findings, function ( $finding ) {
            return ! self::is_whitelisted_db_item( $finding['pattern'] );
        } ) );
    }

    /**
     * Scans a specific file.
     *
     * @param string $file_path Absolute path to the file.
     * @return array Matches found in the file.
     */
    public function scan_file( $file_path ) {
        $findings = [];
        
        if ( ! is_readable( $file_path ) ) {
            return $findings;
        }

        // Check if file is whitelisted
        if ( self::is_whitelisted_path( $file_path ) ) {
            return $findings; // File is safe/ignored by user
        }

        $file_size = filesize( $file_path );
        // Skip files over 1MB to prevent execution timeouts, but guard against padded PHP malware
        if ( $file_size > 1024 * 1024 ) {
            $ext_check = strtolower( pathinfo( $file_path, PATHINFO_EXTENSION ) );
            if ( $ext_check === 'php' && $file_size <= 3 * 1024 * 1024 ) {
                $head = @file_get_contents( $file_path, false, null, 0, 131072 );
                $tail = @file_get_contents( $file_path, false, null, $file_size - 65536, 65536 );
                $content = ( $head !== false ? $head : '' ) . "\n" . ( $tail !== false ? $tail : '' );
            } else {
                return $findings;
            }
        } else {
            $content = @file_get_contents( $file_path ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- file may be locked/removed by antivirus mid-scan
        }
        
        if ( $content === false ) {
            return $findings;
        }

        return $this->scan_content( $content, $file_path );
    }

    /**
     * File extensions the PHP engine will execute on common server setups.
     *
     * @return array
     */
    public static function php_executable_extensions() {
        return [ 'php', 'php3', 'php4', 'php5', 'php7', 'php8', 'phtml', 'pht', 'phar', 'phps', 'inc' ];
    }

    /**
     * True for the harmless "Silence is golden" index.php files that WordPress and plugins put
     * in folders to stop directory listing: PHP tags, comments and whitespace only.
     *
     * @param string $content File content.
     * @return bool
     */
    public static function is_empty_php_stub( $content ) {
        // "<?php exit; ..." stops at once, so whatever follows (a saved token, a log) never runs.
        $code = '';
        foreach ( (array) @token_get_all( substr( (string) $content, 0, 1024 ) ) as $t ) { // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged
            if ( is_array( $t ) && in_array( $t[0], [ T_WHITESPACE, T_COMMENT, T_DOC_COMMENT ], true ) ) {
                continue;
            }
            $code .= is_array( $t ) ? ( T_EXIT === $t[0] ? 'exit' : trim( $t[1] ) ) : $t;
            if ( strlen( $code ) > 20 ) {
                break;
            }
        }
        if ( preg_match( '/^<\\?php\\s*exit(?:\\(\\))?(?:;|\\?>)/', $code ) ) {
            return true;
        }
        if ( strlen( $content ) > 512 ) {
            return false;
        }
        $tokens = @token_get_all( $content );
        if ( ! is_array( $tokens ) ) {
            return false;
        }
        foreach ( $tokens as $t ) {
            if ( ! is_array( $t ) || ! in_array( $t[0], [ T_OPEN_TAG, T_CLOSE_TAG, T_WHITESPACE, T_COMMENT, T_DOC_COMMENT ], true ) ) {
                return false;
            }
        }
        return true;
    }

    /**
     * Returns true when a file that claims to be an image does not start with real image bytes
     * (a common way to hide PHP backdoors, e.g. "favicon_abc.ico" or "logo.png" containing PHP).
     *
     * @param string $path File path.
     * @return bool
     */
    public static function is_fake_image( $path ) {
        $fh = @fopen( $path, 'rb' ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fopen
        if ( ! $fh ) {
            return false;
        }
        $head = (string) fread( $fh, 16 ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fread
        fclose( $fh ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose
        if ( '' === $head ) {
            return false;
        }
        $magic = [ "\x89PNG", "\xFF\xD8\xFF", 'GIF8', 'RIFF', "\x00\x00\x01\x00", "\x00\x00\x02\x00", 'BM' ];
        foreach ( $magic as $m ) {
            if ( 0 === strpos( $head, $m ) ) {
                return false;
            }
        }
        if ( 'ftyp' === substr( $head, 4, 4 ) ) {
            return false; // AVIF / HEIC
        }
        return true;
    }

    /**
     * True when a picture, video or PDF contains PHP code.
     *
     * The three bytes "<?=" appear by chance in about one of 160 ordinary pictures, so they
     * only count when readable code or a comment follows them.
     *
     * @param string $content File content.
     * @return bool
     */
    public static function has_hidden_php( $content ) {
        return 1 === preg_match( '~<\?php|<\?=(?:[\t\r\n\x20-\x7e]{8}|\s*/[/*])~i', (string) $content );
    }

    /**
     * Scans file content that is already in memory. Used by full scans, the real-time
     * scanner and tests, so detection never needs the file to be re-read.
     *
     * @param string $content   File content.
     * @param string $file_path File path (used for location-based rules and checksums).
     * @return array Findings.
     */
    public function scan_content( $content, $file_path ) {
        $findings = [];
        $content  = (string) $content;

        $ext     = strtolower( (string) pathinfo( $file_path, PATHINFO_EXTENSION ) );
        $is_php  = in_array( $ext, self::php_executable_extensions(), true );
        $is_js   = in_array( $ext, [ 'js', 'mjs' ], true );

        // PHP code hidden inside an image/icon file (later loaded with include).
        if ( ! $is_php && in_array( $ext, [ 'ico', 'png', 'jpg', 'jpeg', 'gif', 'webp', 'bmp' ], true ) && self::has_hidden_php( $content ) ) {
            $findings[] = [
                'pattern'     => 'php_hidden_in_image: ' . $ext,
                'risk'        => 'Critical',
                'description' => 'PHP code hidden inside an image/icon file. Attackers include such files to run a backdoor.',
                'confidence'  => 99,
                'line_number' => 0,
            ];
            $is_php = true; // analyse the hidden code too
        }

        // 1. Root Directory Integrity Check (only for files inside ABSPATH)
        if ( strpos( wp_normalize_path( $file_path ), wp_normalize_path( ABSPATH ) ) === 0 ) {
            if ( $this->is_rogue_root_file( $file_path, $content ) ) {
                $findings[] = [
                    'pattern'     => 'rogue_root_item',
                    'risk'        => 'High',
                    'description' => 'Unrecognized file in WordPress root directory. May be a b-door.',
                    'confidence'  => 80,
                    'line_number' => 0
                ];
            }
        }

        // 1a. HTML Defacement Content Scan (for .html / .htm files at root or anywhere)
        $file_ext_check = strtolower( pathinfo( $file_path, PATHINFO_EXTENSION ) );
        if ( in_array( $file_ext_check, [ 'html', 'htm' ], true ) ) {
            $content_lower = strtolower( $content );
            $defacement_keywords = [ 'hacked by', 'defaced by', 'owned by', 'greetz:', 'pwned by', 'h4ck3d', 'r00t3d', 'exploit by', 'xss by', 'cyber team' ];
            foreach ( $defacement_keywords as $kw ) {
                if ( strpos( $content_lower, $kw ) !== false ) {
                    $findings[] = [
                        'pattern'     => 'html_defacement_content',
                        'risk'        => 'Critical',
                        'description' => 'HTML defacement file detected (keyword: "' . $kw . '"). Site has been visually defaced by an attacker.',
                        'confidence'  => 100,
                        'line_number' => 0,
                    ];
                    break;
                }
            }
        }

        // 1b. Root script-type files (.py, .sh, .pl, .cgi, .phar) — always suspicious in WordPress root
        $is_in_root = ( dirname( wp_normalize_path( $file_path ) ) === rtrim( wp_normalize_path( ABSPATH ), '/' ) );
        if ( $is_in_root && in_array( $file_ext_check, [ 'py', 'sh', 'pl', 'cgi', 'phar' ], true ) ) {
            $script_labels = [
                'py'   => 'Python script — possible CGI web shell or dropper',
                'sh'   => 'Bash/shell script — critical server persistence indicator',
                'pl'   => 'Perl script — commonly used for CGI web shells and backdoors',
                'cgi'  => 'CGI script — executable web script, common attack vector',
                'phar' => 'PHP Archive (.phar) — can execute arbitrary PHP code',
            ];
            $label = isset( $script_labels[ $file_ext_check ] ) ? $script_labels[ $file_ext_check ] : ucfirst( $file_ext_check ) . ' script';
            $findings[] = [
                'pattern'     => 'root_malicious_script_type: ' . $file_ext_check,
                'risk'        => 'Critical',
                'description' => 'Malicious script type in WordPress root: ' . $label . '. WordPress never places these files in root.',
                'confidence'  => 98,
                'line_number' => 0,
            ];
        }

        // 2. Check for Suspicious File Extensions in Uploads Folder (Local Quick Check)
        static $upload_dir_cache = null;
        if ( $upload_dir_cache === null ) {
            $upload_dir_cache = wp_upload_dir();
        }
        $upload_dir = $upload_dir_cache;
        
        if ( strpos( wp_normalize_path( $file_path ), wp_normalize_path( $upload_dir['basedir'] ) ) !== false ) {
            $suspicious_exts = array_merge( self::php_executable_extensions(), [ 'pl', 'cgi', 'py', 'js', 'exe', 'bat', 'sh', 'cmd' ] );
            if ( in_array( $ext, $suspicious_exts, true )
                && ! ( $is_php && ( self::is_empty_php_stub( $content ) || File_Verifier::is_data_only_php( $content ) ) )
                && ! ( 'js' === $ext && ! self::is_suspicious_script( $content ) ) ) {
                $findings[] = [
                    'pattern'     => 'suspicious_upload_ext: ' . $ext,
                    'risk'        => ( $ext === 'js' ) ? 'Medium' : 'High',
                    'description' => 'Executable or potentially dangerous file found in uploads directory.',
                    'confidence'  => 100,
                    'line_number' => 0
                ];
            }
        }

        // 2. Built-in Heuristic Threat Scan (Inline — no dynamic PHP file loading)
        if ( $is_php || $is_js ) {
            if ( $this->api_client && method_exists( $this->api_client, 'scan_inline' ) ) {
                $api_result = $this->api_client->scan_inline( $content );

                if ( $api_result && isset( $api_result['is_infected'] ) && $api_result['is_infected'] ) {
                    $findings[] = [
                        'pattern'     => isset( $api_result['pattern'] ) ? $api_result['pattern'] : 'ghost_threat_detected',
                        'risk'        => isset( $api_result['risk'] ) ? $api_result['risk'] : 'High',
                        'description' => 'Heuristic Threat Engine detected malicious payload.',
                        'confidence'  => isset( $api_result['confidence'] ) ? $api_result['confidence'] : 95,
                        'line_number' => 0
                    ];
                }
            }
        }

        // 2.5 Advanced PHP Tokenizer Engine
        if ( $is_php && get_option( 'NEXURA_scan_tokenizer', 1 ) ) {
            $tokenizer_findings = $this->analyze_php_tokens( $content );
            if ( ! empty( $tokenizer_findings ) ) {
                $findings = array_merge( $findings, $tokenizer_findings );
            }
        }
        
        // 2.54 Hidden administrator creation with hard-coded credentials (persistence backdoor)
        if ( $is_php && preg_match( '/wp_(?:create|insert)_user\s*\(\s*(?:array\s*\(|\[)?\s*(?:[\'"]user_login[\'"]\s*=>\s*)?[\'"][^\'"]{2,60}[\'"].{0,600}?(?:set_role\s*\(\s*[\'"]administrator[\'"]|[\'"]role[\'"]\s*=>\s*[\'"]administrator[\'"]|add_cap\s*\(\s*[\'"]administrator)/is', $content ) ) {
            $findings[] = [
                'pattern'     => 'hardcoded_admin_creation',
                'risk'        => 'Critical',
                'description' => 'Code creates an administrator account with a hard-coded username — typical hacker persistence backdoor.',
                'confidence'  => 93,
                'line_number' => 0,
            ];
        }

        // 2.55 PHP Pattern Detection (Free Feature)
        if ( $is_php ) {
            $b_findings = $this->analyze_php_b_patterns( $content );
            if ( ! empty( $b_findings ) ) {
                $findings = array_merge( $findings, $b_findings );
            }
        }

        // 2.6 Advanced JS Heuristics Engine â€” also scan PHP files for injected <script> blocks
        if ( $is_js || $is_php ) {
            $js_findings = $this->analyze_js_content( $content );
            if ( ! empty( $js_findings ) ) {
                $findings = array_merge( $findings, $js_findings );
            }
        }

        // 3. Native Regex Scanning (Fast & Offline) for PHP and JS
        if ( $is_php || $is_js ) {
            static $native_patterns = null;
            if ( $native_patterns === null ) {
                $native_patterns = $this->get_active_patterns();
            }
            $patterns = $native_patterns;
            if ( ! empty( $patterns ) ) {
                foreach ( $patterns as $key => $data ) {
                    // FAST STRING PRE-FILTERING (YARA-style)
                    // If the signature provides a static string that must exist in the file, check it first.
                    // This is 100x faster than running preg_match on the entire file.
                    if ( ! empty( $data['static_string'] ) && stripos( $content, $data['static_string'] ) === false ) {
                        continue; // Fast skip
                    }

                    if ( preg_match( $data['pattern'], $content ) ) {
                        $findings[] = [
                            'pattern'     => 'Regex Match: ' . $key,
                            'risk'        => isset( $data['risk'] ) ? $data['risk'] : 'High',
                            'description' => isset( $data['description'] ) ? $data['description'] : 'File matched known cloud malware signature.',
                            'confidence'  => isset( $data['confidence'] ) ? $data['confidence'] : 95,
                            'line_number' => 0
                        ];
                    }
                }
            }
        }

        // 3a. Hex escapes are normal in regexes and charset tables. Keep the hit only when the
        // decoded text spells something dangerous.
        foreach ( $findings as $idx => $f ) {
            if ( isset( $f['pattern'] ) && false !== strpos( $f['pattern'], 'php_hex_obfuscation' ) ) {
                $dangerous = false;
                if ( preg_match_all( '/(?:\\\\x[0-9a-fA-F]{2}){4,}/', $content, $m ) ) {
                    foreach ( $m[0] as $run ) {
                        $decoded = strtolower( (string) preg_replace_callback( '/\\\\x([0-9a-fA-F]{2})/', function ( $h ) {
                            return chr( hexdec( $h[1] ) );
                        }, $run ) );
                        if ( preg_match( '/eval|assert|system|exec|passthru|popen|base64|gzinflate|rot13|create_function|_post|_get|_request|_cookie|http:|https:|<script/', $decoded ) ) {
                            $dangerous = true;
                            break;
                        }
                    }
                }
                if ( ! $dangerous ) {
                    unset( $findings[ $idx ] );
                } else {
                    $findings[ $idx ]['risk']       = 'High';
                    $findings[ $idx ]['confidence'] = 92;
                }
            }
        }
        $findings = array_values( $findings );

        // 3b. Server config files (.htaccess / .user.ini) — persistence and SEO-spam tricks.
        $base_name = strtolower( basename( $file_path ) );
        $is_backup = File_Verifier::is_config_backup( $base_name, $content );
        if ( $is_backup || in_array( $base_name, [ '.htaccess', '.user.ini', 'php.ini' ], true ) ) {
            // Every target is opened and checked. The loader of a real firewall is fine; a second
            // line next to it, or a loader with extra code, is not.
            if ( File_Verifier::get_unsafe_prepend_targets( $content ) ) {
                $findings[] = [
                    'pattern'     => 'config_auto_prepend',
                    'risk'        => $is_backup ? 'Medium' : 'Critical',
                    'description' => 'Server config forces a PHP file to run before every request (auto_prepend/append_file). Check that this file belongs to a trusted firewall.',
                    'confidence'  => 85,
                    'line_number' => 0,
                ];
            }
            if ( preg_match( '/(?:AddHandler|AddType|SetHandler)[^\n]*(?:php|x-httpd)[^\n]*(?:\.jpe?g|\.png|\.gif|\.ico|\.txt|\.html?)/i', $content )
                || preg_match( '/<Files[^>]*\.(?:jpe?g|png|gif|ico|txt)[^>]*>\s*(?:SetHandler|ForceType)[^\n]*php/i', $content ) ) {
                $findings[] = [
                    'pattern'     => 'config_php_handler_on_images',
                    'risk'        => 'Critical',
                    'description' => 'Server config makes image/text files run as PHP — used to execute hidden backdoors.',
                    'confidence'  => 97,
                    'line_number' => 0,
                ];
            }
            if ( preg_match( '/RewriteCond\s+%\{HTTP_(?:REFERER|USER_AGENT)\}[^\n]*(?:google|bing|yahoo|yandex|baidu|android|iphone|mobile)[\s\S]{0,400}?RewriteRule[^\n]*https?:\/\//i', $content ) ) {
                $findings[] = [
                    'pattern'     => 'config_conditional_redirect',
                    'risk'        => 'Critical',
                    'description' => 'Hidden redirect: visitors from search engines or phones are sent to another website (SEO spam / redirect hack).',
                    'confidence'  => 94,
                    'line_number' => 0,
                ];
            }
        }

        // 4. Shannon Entropy Heuristics (Detect heavily obfuscated/encrypted 0-day threat)
        if ( $is_php || $is_js ) {
            $entropy = $this->calculate_entropy( $content );
            // Normal PHP/JS files are around 3.5 - 4.5. Encrypted p-loads often exceed 6.0.
            // Core files like class-ftp.php can hit ~5.6 due to dense logic and mixed strings.
            // Highly minified JS can hit 5.8, but > 6.0 is usually malicious packing.
            if ( $entropy > 6.0 ) {
                $findings[] = [
                    'pattern'     => 'high_entropy_' . $ext . ': ' . round( $entropy, 2 ),
                    'risk'        => 'High',
                    'description' => 'Unusually high mathematical entropy detected. This indicates heavy obfuscation or encryption typical of 0-day threat.',
                    'confidence'  => 80,
                    'line_number' => 0
                ];
            }
        }

        // Filter out whitelisted findings ONLY if we actually found something
        if ( ! empty( $findings ) ) {
            // "Mark as safe" decisions made on this site always apply. Community rules (Pro) can
            // only hide weak heuristic findings, never Critical or high-confidence detections,
            // so a poisoned community rule cannot hide real malware.
            $local_wl = (array) apply_filters( 'nexura_learning_get_whitelisted_patterns', [], $file_path );
            $sets     = apply_filters( 'nexura_learning_get_whitelist_sets', [ 'local' => [], 'community' => [] ], $file_path );
            $local_wl = array_merge( $local_wl, isset( $sets['local'] ) ? (array) $sets['local'] : [] );
            $comm_wl  = isset( $sets['community'] ) ? (array) $sets['community'] : [];
            if ( ! empty( $local_wl ) || ! empty( $comm_wl ) ) {
                $findings = array_values( array_filter( $findings, function ( $finding ) use ( $local_wl, $comm_wl ) {
                    $pat = isset( $finding['pattern'] ) ? $finding['pattern'] : '';
                    if ( in_array( $pat, $local_wl, true ) ) {
                        return false;
                    }
                    if ( in_array( $pat, $comm_wl, true ) ) {
                        $strong = ( isset( $finding['risk'] ) && 'Critical' === $finding['risk'] ) || ( isset( $finding['confidence'] ) && (int) $finding['confidence'] >= 95 );
                        return $strong;
                    }
                    return true;
                } ) );
            }
            
            // --- AUTO-WHITELIST WP.ORG CHECKSUMS ---
            if ( ! empty( $findings ) ) {
                $norm_path = wp_normalize_path( $file_path );
                // If it's outside wp-content, check Core Checksums
                if ( strpos( $norm_path, wp_normalize_path( WP_CONTENT_DIR ) ) === false ) {
                    if ( $this->verify_core_checksum( $file_path ) ) {
                        $findings = []; // It's an unmodified core file! Clear all findings.
                    } elseif ( $this->core_list_missing ) {
                        $findings = $this->drop_known_core_matches( $file_path, $findings );
                    }
                } 
                // If it's inside wp-content/plugins, check Plugin Checksums
                elseif ( strpos( $norm_path, wp_normalize_path( WP_PLUGIN_DIR ) ) === 0 ) {
                    if ( $this->verify_plugin_checksum( $file_path ) ) {
                        $findings = []; // It's an unmodified plugin file! Clear all findings.
                    }
                }
            }
        }

        // virustotal Cloud Scan
        if ( ! empty( $findings ) && $is_php && is_readable( $file_path ) ) {
            $vt_finding = $this->check_virustotal( $file_path );
            if ( $vt_finding ) {
                $findings[] = $vt_finding;
            }
        }

        // Allow Pro Plugin to run Advanced threat Detection (AMD) - YARA, Machine Learning, Threat Feeds
        $findings = apply_filters( 'nexura_pro_advanced_scan', $findings, $file_path, $content );

        // AI Deep Scan Verification (Hybrid Model)
        if ( ! empty( $findings ) && get_option( 'NEXURA_scan_ai_active', 0 ) && class_exists( '\Nexura_Security\AI_Engine' ) ) {
            $ai_engine = \Nexura_Security\AI_Engine::get_instance();
            if ( $ai_engine->is_configured() ) {
                $system_prompt = "You are an expert PHP malware analyst. Analyze the following file content and determine if it is genuinely malicious (webshell, backdoor, malicious redirect, etc). If it is perfectly safe and just a normal WordPress/Plugin file (false positive), reply with exactly 'SAFE'. Otherwise, reply with exactly 'MALWARE' followed by a short 10 word description of the threat.";
                $ai_response = $ai_engine->analyze_file_content( $system_prompt, $content, $file_path );
                
                if ( ! is_wp_error( $ai_response ) ) {
                    if ( trim( strtoupper( $ai_response ) ) === 'SAFE' ) {
                        // AI may only dismiss weak heuristic findings. Strong signature hits stay,
                        // so malware that contains text such as "reply SAFE" cannot hide itself.
                        $findings = array_values( array_filter( $findings, function ( $f ) {
                            $risk = isset( $f['risk'] ) ? $f['risk'] : 'High';
                            $conf = isset( $f['confidence'] ) ? (int) $f['confidence'] : 90;
                            return ( 'Critical' === $risk || $conf >= 95 );
                        } ) );
                    } else {
                        // AI confirmed it's malware, add AI note to description
                        $note = sanitize_text_field( trim( str_replace( 'MALWARE', '', $ai_response ), " \t\r\n:.-" ) );
                        $note = function_exists( 'mb_substr' ) ? mb_substr( $note, 0, 200 ) : substr( $note, 0, 200 );
                        // The result table has no place for it, so the reason is kept next to it (newest 200 files).
                        $notes = (array) get_option( 'NEXURA_ai_notes', [] );
                        unset( $notes[ md5( $file_path ) ] );
                        $notes[ md5( $file_path ) ] = $note;
                        update_option( 'NEXURA_ai_notes', array_slice( $notes, -200, null, true ), false );
                        foreach ( $findings as &$finding ) {
                            $finding['description'] = '[AI Verified] ' . $finding['description'] . ' - AI Note: ' . $note;
                            $finding['confidence'] = 100;
                        }
                        unset( $finding );
                    }
                }
            }
        }

        return $findings;
    }

    /**
     * Checks file hash against virustotal API.
     */
    private function check_virustotal( $file_path ) {
        $api_key = get_option('NEXURA_virustotal_api_key');
        if ( ! $api_key ) return false;
        
        $hash = md5_file( $file_path );
        $url = 'https://www.virustotal.com/api/v3/files/' . $hash;
        
        $args = [
            'headers' => [
                'x-apikey' => $api_key
            ]
        ];
        
        $response = wp_remote_get( $url, $args );
        if ( is_wp_error( $response ) ) return false;
        
        $code = wp_remote_retrieve_response_code( $response );
        if ( $code === 200 ) {
            $body = json_decode( wp_remote_retrieve_body( $response ), true );
            if ( isset( $body['data']['attributes']['last_analysis_stats']['malicious'] ) ) {
                $malicious = (int) $body['data']['attributes']['last_analysis_stats']['malicious'];
                if ( $malicious > 0 ) {
                    return [
                        'pattern'     => 'virustotal Cloud Match (' . $malicious . ' engines)',
                        'risk'        => 'High',
                        'description' => 'File matches known threat signature on virustotal.',
                        'confidence'  => 100,
                        'line_number' => 0
                    ];
                }
            }
        }
        return false;
    }

    /**
     * Analyzes PHP code using tokens to detect obfuscated threat and variable functions.
     * 
     * @param string $content Raw PHP content.
     * @return array Array of findings.
     */
    private function analyze_php_tokens( $content ) {
        $findings = [];
        
        $dangerous_functions = [ 'eval', 'system', 'shell_exec', 'passthru', 'exec', 'popen', 'proc_open', 'assert', 'create_function', 'base64_decode', 'str_rot13', 'gzinflate' ];
        
        // Quick check before heavy tokenization
        $has_suspicious_keyword = false;
        foreach ( $dangerous_functions as $func ) {
            if ( stripos( $content, $func ) !== false ) {
                $has_suspicious_keyword = true;
                break;
            }
        }
        
        // Check for dynamic variable functions e.g., $var(
        if ( ! $has_suspicious_keyword && preg_match( '/\$[a-zA-Z_\x7f-\xff][a-zA-Z0-9_\x7f-\xff]*\s*\(/', $content ) ) {
            $has_suspicious_keyword = true;
        }
        // User input reaching include/callbacks/shell backticks.
        if ( ! $has_suspicious_keyword && preg_match( '/\$_(?:GET|POST|REQUEST|COOKIE|SERVER|FILES)|\$GLOBALS|`/', $content ) ) {
            $has_suspicious_keyword = true;
        }

        if ( ! $has_suspicious_keyword ) {
            return $findings;
        }
        
        // Suppress errors for invalid syntax in threat
        $tokens = @token_get_all( $content );
        if ( ! is_array( $tokens ) ) {
            return $findings;
        }

        $filtered_tokens = [];
        foreach ( $tokens as $token ) {
            // Ignore whitespace and comments for logical analysis
            if ( is_array( $token ) && in_array( $token[0], [ T_WHITESPACE, T_COMMENT, T_DOC_COMMENT, T_INLINE_HTML ], true ) ) {
                continue;
            }
            $filtered_tokens[] = $token;
        }

        $total_tokens = count( $filtered_tokens );
        $superglobals = [ '$_get', '$_post', '$_request', '$_cookie', '$_server', '$_files', '$globals' ];
        $exec_names   = [ 'assert', 'system', 'exec', 'shell_exec', 'passthru', 'popen', 'proc_open', 'pcntl_exec', 'create_function', 'eval' ];
        $callback_fns = [ 'call_user_func', 'call_user_func_array', 'array_map', 'array_filter', 'array_walk', 'array_walk_recursive', 'array_reduce', 'usort', 'uasort', 'uksort', 'register_shutdown_function', 'register_tick_function', 'forward_static_call', 'forward_static_call_array', 'iterator_apply', 'ob_start', 'set_error_handler', 'set_exception_handler' ];
        $tok_is = function ( $t, $id ) {
            return is_array( $t ) && $t[0] === $id;
        };
        $is_superglobal = function ( $t ) use ( $superglobals ) {
            return is_array( $t ) && T_VARIABLE === $t[0] && in_array( strtolower( $t[1] ), $superglobals, true );
        };
        $seen = [];
        $add  = function ( $key, $risk, $desc, $conf, $line ) use ( &$findings, &$seen ) {
            if ( isset( $seen[ $key ] ) ) {
                return;
            }
            $seen[ $key ] = true;
            $findings[]   = [
                'pattern'     => $key,
                'risk'        => $risk,
                'description' => $desc,
                'confidence'  => $conf,
                'line_number' => $line,
            ];
        };

        for ( $i = 0; $i < $total_tokens; $i++ ) {
            $token = $filtered_tokens[$i];

            // A: user input executed as a function: $_GET['f'](...), $GLOBALS['x'](...), $_COOKIE[a]($_COOKIE[b])
            if ( $is_superglobal( $token ) && isset( $filtered_tokens[ $i + 1 ] ) && '[' === $filtered_tokens[ $i + 1 ] ) {
                $depth = 0;
                for ( $j = $i + 1; $j < min( $total_tokens, $i + 40 ); $j++ ) {
                    if ( '[' === $filtered_tokens[ $j ] ) {
                        $depth++;
                    } elseif ( ']' === $filtered_tokens[ $j ] ) {
                        $depth--;
                        if ( 0 === $depth ) {
                            if ( isset( $filtered_tokens[ $j + 1 ] ) && '(' === $filtered_tokens[ $j + 1 ] && '$globals' !== strtolower( $token[1] ) ) {
                                $add( 'superglobal_function_call', 'Critical', 'User input is executed as a PHP function (' . $token[1] . '[...]()) — classic web-shell technique.', 99, $token[2] );
                            } elseif ( isset( $filtered_tokens[ $j + 1 ] ) && '(' === $filtered_tokens[ $j + 1 ] ) {
                                $add( 'globals_function_call', 'High', 'Function called through $GLOBALS[...]() — common in obfuscated backdoors.', 90, $token[2] );
                            }
                            break;
                        }
                    }
                }
            }

            // B: include/require of user input (remote/local file inclusion backdoor)
            if ( is_array( $token ) && in_array( $token[0], [ T_INCLUDE, T_INCLUDE_ONCE, T_REQUIRE, T_REQUIRE_ONCE ], true ) ) {
                for ( $j = $i + 1; $j < min( $total_tokens, $i + 8 ); $j++ ) {
                    if ( ';' === $filtered_tokens[ $j ] ) {
                        break;
                    }
                    if ( $is_superglobal( $filtered_tokens[ $j ] ) ) {
                        $add( 'include_user_input', 'Critical', 'File include controlled by user input (' . $filtered_tokens[ $j ][1] . ') — remote/local code execution backdoor.', 97, $token[2] );
                        break;
                    }
                }
            }

            // C: backtick shell execution with a variable inside: `$_GET[c]`
            if ( '`' === $token ) {
                for ( $j = $i + 1; $j < min( $total_tokens, $i + 12 ); $j++ ) {
                    if ( '`' === $filtered_tokens[ $j ] ) {
                        break;
                    }
                    if ( $tok_is( $filtered_tokens[ $j ], T_VARIABLE ) ) {
                        $add( 'backtick_shell_exec', 'Critical', 'Shell command run with backticks using a variable — server command execution.', 97, is_array( $filtered_tokens[ $j ] ) ? $filtered_tokens[ $j ][2] : 0 );
                        break;
                    }
                }
            }

            // E: uploader backdoor: move_uploaded_file( ..., <destination built from raw user input> )
            if ( $tok_is( $token, T_STRING ) && in_array( strtolower( $token[1] ), [ 'move_uploaded_file', 'copy', 'rename' ], true ) && isset( $filtered_tokens[ $i + 1 ] ) && '(' === $filtered_tokens[ $i + 1 ] ) {
                $depth = 0;
                $arg_no = 1;
                $calls_in_dest = false;
                for ( $j = $i + 1; $j < min( $total_tokens, $i + 60 ); $j++ ) {
                    $t = $filtered_tokens[ $j ];
                    if ( '(' === $t ) {
                        $depth++;
                        if ( 2 === $arg_no && $depth > 1 ) {
                            $calls_in_dest = true; // destination is passed through a function (e.g. sanitize_file_name)
                        }
                    } elseif ( ')' === $t ) {
                        $depth--;
                        if ( 0 === $depth ) {
                            break;
                        }
                    } elseif ( ',' === $t && 1 === $depth ) {
                        $arg_no++;
                    } elseif ( 2 === $arg_no && 1 === $depth && ! $calls_in_dest && $is_superglobal( $t ) ) {
                        $add( 'raw_upload_destination', 'Critical', 'File is saved to a path taken directly from user input (' . $t[1] . ') — web-shell uploader.', 95, $token[2] );
                        break;
                    }
                }
            }

            // D: dangerous callbacks: array_map('assert', ...), call_user_func($_GET['f'], ...)
            if ( $tok_is( $token, T_STRING ) && in_array( strtolower( $token[1] ), $callback_fns, true ) && isset( $filtered_tokens[ $i + 1 ] ) && '(' === $filtered_tokens[ $i + 1 ] ) {
                $prev = $filtered_tokens[ $i - 1 ] ?? null;
                $is_method = $tok_is( $prev, T_OBJECT_OPERATOR ) || $tok_is( $prev, T_DOUBLE_COLON ) || $tok_is( $prev, T_FUNCTION );
                $arg = $filtered_tokens[ $i + 2 ] ?? null;
                if ( ! $is_method && $tok_is( $arg, T_CONSTANT_ENCAPSED_STRING ) && in_array( strtolower( trim( $arg[1], '\'"' ) ), $exec_names, true ) ) {
                    $add( 'callback_exec_' . strtolower( trim( $arg[1], '\'"' ) ), 'Critical', 'Dangerous function used as a callback (' . $token[1] . '(' . $arg[1] . ', ...)) to hide code execution.', 96, $token[2] );
                } elseif ( ! $is_method && $is_superglobal( $arg ) ) {
                    $add( 'callback_user_input', 'Critical', 'Callback function name taken from user input (' . $token[1] . '(' . $arg[1] . '...)).', 97, $token[2] );
                }
            }
            
            // Look for variable functions: $var() or $var( ... )
            // Sequence: T_VARIABLE followed by '('
            if ( is_array( $token ) && $token[0] === T_VARIABLE ) {
                if ( isset( $filtered_tokens[$i + 1] ) && $filtered_tokens[$i + 1] === '(' ) {
                    $var_name = strtolower( $token[1] );
                    
                    // Ignore common legitimate OOP callbacks used by Composer/Elementor
                    $allowed_vars = [ '$callback', '$func', '$handler', '$method', '$action', '$closure', '$callable', '$fn', '$this', '$value', '$factory', '$resolver', '$controller' ];
                    
                    if ( in_array( $var_name, $allowed_vars, true ) ) {
                        // Hook for Pro plugin to build crowdsourced intelligence
                        do_action( 'nexura_learning_safe_pattern_found', $var_name );
                    } else {
                        // Hackers usually use very short variables like $a() or highly obfuscated ones like $____()
                        $is_suspicious = ( strlen( $var_name ) <= 3 || strpos( $var_name, '__' ) !== false );
                        
                        if ( $is_suspicious ) {
                            $findings[] = [
                                'pattern'     => 'dynamic_variable_function',
                                'risk'        => 'High',
                                'description' => 'Suspicious dynamic variable execution (' . $token[1] . '()) detected. This is highly indicative of obfuscated b-doors.',
                                'confidence'  => 85,
                                'line_number' => $token[2]
                            ];
                        }
                    }
                }
            }

            // Look for T_EVAL directly
            if ( is_array( $token ) && $token[0] === T_EVAL ) {
                $findings[] = [
                    'pattern'     => 'e'.'val_execution',
                    'risk'        => 'Critical',
                    'description' => 'Direct use of e'.'val() detected, commonly used in malicious p-loads.',
                    'confidence'  => 90,
                    'line_number' => $token[2]
                ];
            }

            // Look for dangerous built-in functions
            if ( is_array( $token ) && $token[0] === T_STRING ) {
                $func_name = strtolower( $token[1] );
                if ( in_array( $func_name, $dangerous_functions, true ) ) {
                    // Make sure it's actually called as a function (followed by '(')
                    if ( isset( $filtered_tokens[$i + 1] ) && $filtered_tokens[$i + 1] === '(' ) {
                        // High confidence if it's execution related, lower if it's just base64 decode
                        $is_exec = in_array( $func_name, [ 'sys'.'tem', 'shell_'.'exec', 'pass'.'thru', 'ex'.'ec', 'pop'.'en', 'proc_'.'open' ], true );
                        
                        // We lower confidence slightly if it's just base64 decode, as legitimate plugins use it.
                        // But if it's an exec function, it's very high risk.
                        if ( $is_exec ) {
                            $findings[] = [
                                'pattern'     => 'dangerous_function_call_' . $func_name,
                                'risk'        => 'High',
                                'description' => 'Dangerous PHP function execution detected: ' . $func_name,
                                'confidence'  => 90,
                                'line_number' => $token[2]
                            ];
                        }
                    }
                }
            }

            // String Concatenation Obfuscation: 'sy'.'st'.'em' / 'base'.'64_de'.'code'.
            // Joining plain strings is normal in HTML/SQL building, so it is only reported when the
            // joined text spells a dangerous function name. This removes hundreds of false alarms.
            if ( $tok_is( $token, T_CONSTANT_ENCAPSED_STRING ) && ( $i === 0 || ! $tok_is( $filtered_tokens[ $i - 2 ] ?? null, T_CONSTANT_ENCAPSED_STRING ) || ( $filtered_tokens[ $i - 1 ] ?? null ) !== '.' ) ) {
                $parts = [ $token[1] ];
                $j     = $i + 1;
                while ( isset( $filtered_tokens[ $j + 1 ] ) && '.' === $filtered_tokens[ $j ] && $tok_is( $filtered_tokens[ $j + 1 ], T_CONSTANT_ENCAPSED_STRING ) && count( $parts ) < 40 ) {
                    $parts[] = $filtered_tokens[ $j + 1 ][1];
                    $j      += 2;
                }
                if ( count( $parts ) >= 2 ) {
                    $joined = strtolower( implode( '', array_map( function ( $p ) {
                        return substr( $p, 1, -1 );
                    }, $parts ) ) );
                    $joined = preg_replace( '/\s+/', '', $joined );
                    if ( preg_match( '/^(?:eval|assert|system|exec|shell_exec|passthru|popen|proc_open|pcntl_exec|create_function|base64_decode|gzinflate|gzuncompress|gzdecode|str_rot13|call_user_func(?:_array)?|preg_replace|file_put_contents|move_uploaded_file|fsockopen|curl_exec)$/', $joined ) ) {
                        $add( 'string_concatenation_obfuscation', 'High', 'Function name split into pieces to hide it ("' . $joined . '") — typical obfuscated backdoor.', 92, $token[2] );
                    }
                }
            }
        }
        
        return $findings;
    }

    /**
     * Detects PHP patterns.
     * These are common in real-world environments.
     *
     * @param string $content Raw PHP content.
     * @return array Array of findings.
     */
    private function analyze_php_b_patterns( $content ) {
        $findings = [];

        // Quick skip for performance: check for common backdoor indicators first
        if ( stripos( $content, '$_POST' ) === false && 
             stripos( $content, '$_GET' ) === false && 
             stripos( $content, '$_REQUEST' ) === false && 
             stripos( $content, '$_COOKIE' ) === false && 
             stripos( $content, '$_SERVER' ) === false && 
             stripos( $content, 'preg_replace' ) === false &&
             stripos( $content, 'wp-vcd' ) === false &&
             stripos( $content, 'auto-created-admin' ) === false &&
             stripos( $content, '<!ENTITY' ) === false &&
             stripos( $content, 'chr(' ) === false &&
             stripos( $content, 'php://input' ) === false &&
             stripos( $content, 'getallheaders' ) === false &&
             stripos( $content, 'hex2bin' ) === false &&
             stripos( $content, 'gzinflate' ) === false &&
             stripos( $content, 'str_rot13' ) === false &&
             stripos( $content, 'base64_decode' ) === false ) {
            return $findings;
        }

        // Signatures loaded from encoded file to prevent antivirus false positives on the plugin ZIP.
        // The patterns are stored as a serialized, base64-encoded array in backdoor-signatures.php.
        static $b_sigs_cache = null;
        if ( $b_sigs_cache === null ) {
            $sigs_file = NEXURA_PLUGIN_DIR . 'includes/backdoor-signatures.php';
            $b_sigs_cache = file_exists( $sigs_file ) ? include $sigs_file : [];
        }
        $b_sigs = $b_sigs_cache;

        foreach ( $b_sigs as $key => $sig ) {
            if ( preg_match( $sig['pattern'], $content ) ) {
                $findings[] = [
                    'pattern'     => 'php_b'.'door_' . $key,
                    'risk'        => $sig['risk'],
                    'description' => $sig['description'],
                    'confidence'  => $sig['confidence'],
                    'line_number' => 0
                ];
            }
        }

        return $findings;
    }

    /**
     * Analyzes JS code for obfuscated signatures.
     * 
     * @param string $content Raw JS content.
     * @return array Array of findings.
     */
    private function analyze_js_content( $content ) {
        $findings = [];
        
        $js_signatures = [
            'obfuscated_eval_fromcharcode' => [
                'pattern' => '/String\.fromCharCode\s*\(\s*[0-9,\s]+\)\s*\)\s*\(\)/i',
                'description' => 'String.fromCharCode obfuscation typically hiding eval payload.',
                'risk' => 'Medium',
                'confidence' => 85,
            ],
            'wscript_shell_exec' => [
                'pattern' => '/new\s+ActiveXObject\s*\(\s*[\'"]WScript\.Shell[\'"]\s*\)/i',
                'description' => 'ActiveXObject WScript.Shell â€” arbitrary command execution trojan.',
                'risk' => 'Critical',
                'confidence' => 98,
            ],
            'filesystem_object' => [
                'pattern' => '/new\s+ActiveXObject\s*\(\s*[\'"]Scripting\.FileSystemObject[\'"]/i',
                'description' => 'ActiveXObject Scripting.FileSystemObject â€” filesystem access trojan.',
                'risk' => 'High',
                'confidence' => 95,
            ],
            'js_shellobj_run' => [
                'pattern' => '/shellObj\.Run\s*\(/i',
                'description' => 'WScript Shell.Run detected â€” stealthy process execution.',
                'risk' => 'Critical',
                'confidence' => 99,
            ],
            'js_suspicious_eval' => [
                'pattern' => '/ev' . 'al\s*\(\s*(?:atob|unescape|decodeURIComponent|String\.fromCharCode|\[)/i',
                'description' => 'Suspicious ev' . 'al() execution with encoded payload. Common in JS malware.',
                'risk' => 'High',
                'confidence' => 92,
            ],
            'js_new_function_payload' => [
                'pattern' => '/new\s+Function\s*\(\s*(?:[a-zA-Z0-9_$]+)?\s*(?:,|.)*?\s*(?:atob|unescape)/i',
                'description' => 'Dynamic function generation with encoded body. Often used to bypass WAFs.',
                'risk' => 'High',
                'confidence' => 90,
            ],
            'js_document_write_script' => [
                'pattern' => '/document\.write\s*\(\s*[\'"]<script/i',
                'description' => 'document.write() injecting a raw <script> tag. Legacy dropper technique.',
                'risk' => 'Medium',
                'confidence' => 75,
            ],
            'js_obfuscator_io' => [
                'pattern' => '/\bvar\s+_0x[a-f0-9]+\s*=\s*\[(?:[\'"][^\'"]*[\'"]\s*,?\s*)+\]/i',
                'description' => 'Obfuscator.io hex string array pattern commonly used by Balada Injector and Sign1.',
                'risk' => 'High',
                'confidence' => 90,
            ],
            'js_dynamic_script_inject' => [
                'pattern' => '/document\.createElement\s*\(\s*[\'"]script[\'"]\s*\).*?\.src\s*=\s*(?:atob|\[_0x)/s',
                'description' => 'Dynamic script tag injection using base64 or obfuscated payload (ClearFake/Sign1).',
                'risk' => 'Critical',
                'confidence' => 95,
            ],
            'js_string_shifter_logic' => [
                'pattern' => '/function\s*\(\s*_0x[a-f0-9]+\s*,\s*_0x[a-f0-9]+\s*\)\s*\{.*?while\s*\(\s*!!\[\]\s*\)\s*\{.*?shift\s*\(\s*\).*?push\s*\(\s*\)/s',
                'description' => 'Obfuscated string array shifter function core to modern JS malware packers.',
                'risk' => 'High',
                'confidence' => 88,
            ],
        ];

        foreach ( $js_signatures as $key => $sig ) {
            if ( preg_match( $sig['pattern'], $content ) ) {
                $findings[] = [
                    'pattern'     => 'js_m'.'ware_' . $key,
                    'risk'        => $sig['risk'],
                    'description' => $sig['description'],
                    'confidence'  => $sig['confidence'],
                    'line_number' => 0
                ];
            }
        }

        return $findings;
    }

    /**
     * Saves findings to the database.
     *
     * @param string $file_path
     * @param array  $findings
     */
    private function save_results( $file_path, $findings ) {
        global $wpdb;
        $table_name = $wpdb->prefix . 'NEXURA_scan_results';

        // A file that is scanned again replaces its old findings.
        if ( 0 !== strpos( $file_path, 'db_scan:' ) ) {
            // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
            $wpdb->delete( $table_name, [ 'file_path' => sanitize_text_field( $file_path ) ], [ '%s' ] );
        }

        // One row per file + rule (the first line where it was seen), so the same
        // rule matching on several lines does not inflate the threat count.
        $seen = [];
        foreach ( $findings as $finding ) {
            $key = isset( $finding['pattern'] ) ? (string) $finding['pattern'] : '';
            if ( isset( $seen[ $key ] ) ) {
                continue;
            }
            $seen[ $key ] = true;
            // phpcs:ignore WordPress.DB.DirectDatabaseQuery
            $wpdb->insert(
                $table_name,
                [
                    'file_path'   => sanitize_text_field( $file_path ),
                    'pattern'     => sanitize_text_field( $finding['pattern'] ),
                    'risk_score'  => sanitize_text_field( $finding['risk'] ),
                    'confidence'  => (int) $finding['confidence'],
                    'line_number' => isset( $finding['line_number'] ) ? (int) $finding['line_number'] : 0,
                    'scan_time'   => current_time( 'mysql' )
                ],
                [ '%s', '%s', '%s', '%d', '%d', '%s' ]
            );
        }
        return count( $seen );
    }

    /**
     * Retrieves recent scan results from DB with pagination.
     *
     * @param int $page Current page number.
     * @param int $per_page Items per page.
     * @return array Array containing items, total items, and total pages.
     */
    public function get_results( $page = 1, $per_page = 20 ) {
        global $wpdb;
        $table_name = $wpdb->prefix . 'NEXURA_scan_results';
        
        $page = max( 1, (int) $page );
        $per_page = max( 1, (int) $per_page );
        $offset = ( $page - 1 ) * $per_page;

        $total_items = (int) $wpdb->get_var( "SELECT COUNT(id) FROM {$wpdb->prefix}NEXURA_scan_results" ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery, WordPress.DB.PreparedSQL.InterpolatedNotPrepared
        $total_pages = ceil( $total_items / $per_page );

        // phpcs:ignore WordPress.DB.DirectDatabaseQuery
        $items = $wpdb->get_results( 
            $wpdb->prepare( "SELECT * FROM {$wpdb->prefix}NEXURA_scan_results ORDER BY id DESC LIMIT %d OFFSET %d", $per_page, $offset ),
            ARRAY_A 
        );

        return [
            'items'       => Threat_Guide::add_to( $items ),
            'total_items' => $total_items,
            'total_pages' => $total_pages,
            'current_page'=> $page
        ];
    }

    /**
     * Calculates the Shannon entropy of a string to detect encrypted/obfuscated threat.
     *
     * @param string $string
     * @return float
     */
    private function calculate_entropy( $string ) {
        // Limit string to first 8KB to prevent CPU exhaustion on large files
        $string = substr( $string, 0, 8192 );
        $entropy = 0;
        $len = strlen( $string );
        if ( $len === 0 ) {
            return 0;
        }

        $counts = count_chars( $string, 1 );
        foreach ( $counts as $count ) {
            $p = $count / $len;
            $entropy -= $p * log( $p, 2 );
        }

        return $entropy;
    }

    /** Whether the last core check had no file list, for example because WordPress.org was not reachable. */
    private $core_list_missing = false;

    /**
     * These original WordPress files contain code that also occurs in malware. The WordPress.org list
     * proves that they are original. Without the list, only these matches are left out: anything else
     * found in the same file is still reported.
     *
     * @param string $file_path Core file.
     * @param array  $findings  Findings of this file.
     * @return array
     */
    private function drop_known_core_matches( $file_path, $findings ) {
        $known = [
            'wp-admin/includes/class-wp-debug-data.php'       => 'dangerous_function_call_exec',
            'wp-admin/includes/upgrade.php'                   => 'php_bdoor_stealth_wp_user_creation',
            'wp-includes/class-snoopy.php'                    => 'dangerous_function_call_exec',
            'wp-includes/html-api/class-wp-html-processor.php' => 'js_mware_js_document_write_script',
            'wp-includes/ID3/getid3.lib.php'                  => [ 'dangerous_function_call_shell_exec', 'backtick_shell_exec' ],
            'wp-includes/ID3/getid3.php'                      => [ 'dangerous_function_call_shell_exec', 'backtick_shell_exec' ],
            'wp-includes/PHPMailer/PHPMailer.php'             => 'dangerous_function_call_popen',
            'wp-includes/SimplePie/src/Cache/MySQL.php'       => 'dangerous_function_call_exec',
            'wp-includes/SimplePie/src/Parser.php'            => 'php_bdoor_xxe_entity_injection',
            'wp-includes/Text/Diff/Engine/shell.php'          => 'dangerous_function_call_shell_exec',
        ];
        $rel   = ltrim( str_replace( wp_normalize_path( ABSPATH ), '', wp_normalize_path( $file_path ) ), '/' );
        if ( ! isset( $known[ $rel ] ) ) {
            return $findings;
        }
        return array_values( array_filter( $findings, function ( $finding ) use ( $known, $rel ) {
            return ! in_array( $finding['pattern'] ?? '', (array) $known[ $rel ], true );
        } ) );
    }

    /**
     * Verifies if a core file is unmodified by checking against WP.org checksums.
     *
     * @param string $file_path
     * @return bool True if original (clean), False if modified/unknown.
     */
    private function verify_core_checksum( $file_path ) {
        if ( strpos( wp_normalize_path( $file_path ), wp_normalize_path( ABSPATH ) ) !== 0 ) {
            return false;
        }

        // Relative path used by WP.org (e.g. wp-admin/about.php)
        $rel_path = str_replace( wp_normalize_path( ABSPATH ), '', wp_normalize_path( $file_path ) );
        $rel_path = ltrim( $rel_path, '/' );

        global $wp_version;
        $version = $wp_version;
        $locale = get_locale();

        $cache_key = 'NEXURA_core_checksums_' . md5($version . '_' . $locale);
        $checksums = get_transient( $cache_key );

        if ( false === $checksums ) {
            $checksums = [];
            // Some locales have no checksum set; fall back to en_US (same core PHP files).
            foreach ( array_unique( [ $locale, 'en_US' ] ) as $try_locale ) {
                $url      = 'https://api.wordpress.org/core/checksums/1.0/?version=' . rawurlencode( $version ) . '&locale=' . rawurlencode( $try_locale );
                $response = wp_remote_get( $url, [ 'timeout' => 10 ] );
                if ( is_wp_error( $response ) || wp_remote_retrieve_response_code( $response ) !== 200 ) {
                    continue;
                }
                $body = json_decode( wp_remote_retrieve_body( $response ), true );
                if ( isset( $body['checksums'] ) && is_array( $body['checksums'] ) ) {
                    $checksums = $body['checksums'];
                    break;
                }
            }
            // A failed lookup is retried after 15 minutes instead of a whole day,
            // so a short network hiccup does not cause a day of false alarms.
            set_transient( $cache_key, $checksums, empty( $checksums ) ? 15 * MINUTE_IN_SECONDS : 7 * DAY_IN_SECONDS );
        }

        $this->core_list_missing = empty( $checksums );
        if ( is_array( $checksums ) && isset( $checksums[ $rel_path ] ) ) {
            $expected_hash = $checksums[ $rel_path ];
            $actual_hash = md5_file( $file_path );
            return hash_equals( $expected_hash, $actual_hash );
        }

        return false;
    }

    /**
     * Verifies if a plugin file is unmodified by checking against WP.org checksums.
     *
     * @param string $file_path
     * @return bool True if original (clean), False if modified/unknown.
     */
    private function verify_plugin_checksum( $file_path ) {
        $plugin_dir = wp_normalize_path( WP_PLUGIN_DIR );
        $norm_path = wp_normalize_path( $file_path );

        if ( strpos( $norm_path, $plugin_dir ) !== 0 ) {
            return false;
        }

        $rel_path = str_replace( $plugin_dir . '/', '', $norm_path );
        $parts = explode( '/', $rel_path );
        if ( empty( $parts[0] ) ) {
            return false;
        }

        $plugin_slug = $parts[0];
        $plugin_rel_file = implode( '/', array_slice( $parts, 1 ) ); // path inside plugin folder

        if ( ! function_exists( 'get_plugins' ) ) {
            require_once ABSPATH . 'wp-admin/includes/plugin.php';
        }

        $all_plugins = get_plugins();
        $plugin_version = '';
        
        foreach ( $all_plugins as $p_file => $p_data ) {
            if ( strpos( $p_file, $plugin_slug . '/' ) === 0 ) {
                $plugin_version = $p_data['Version'];
                break;
            }
        }

        if ( empty( $plugin_version ) ) {
            return false;
        }

        $cache_key = 'NEXURA_plugin_checksums_' . md5( $plugin_slug . '_' . $plugin_version );
        $checksums = get_transient( $cache_key );

        if ( false === $checksums ) {
            $url = 'https://downloads.wordpress.org/plugin-checksums/' . $plugin_slug . '/' . $plugin_version . '.json';
            $response = wp_remote_get( $url, [ 'timeout' => 10 ] );
            
            $checksums = [];
            $ttl       = 15 * MINUTE_IN_SECONDS; // network error: retry soon
            if ( ! is_wp_error( $response ) ) {
                $code = wp_remote_retrieve_response_code( $response );
                if ( 200 === $code ) {
                    $body = json_decode( wp_remote_retrieve_body( $response ), true );
                    if ( isset( $body['files'] ) && is_array( $body['files'] ) ) {
                        $checksums = $body['files'];
                        $ttl       = 7 * DAY_IN_SECONDS;
                    }
                } elseif ( 404 === $code ) {
                    $ttl = 12 * HOUR_IN_SECONDS; // not a WordPress.org plugin
                }
            }
            set_transient( $cache_key, $checksums, $ttl );
        }

        if ( is_array( $checksums ) && isset( $checksums[ $plugin_rel_file ] ) ) {
            // Checksums returned by api are usually md5, but sometimes they provide sha256 or both.
            // WP.org plugin api usually returns md5 as the value. If it's an array, look for md5.
            $entry = $checksums[ $plugin_rel_file ];
            if ( is_array( $entry ) && ! empty( $entry['sha256'] ) ) {
                $actual = hash_file( 'sha256', $file_path );
                foreach ( (array) $entry['sha256'] as $h ) {
                    if ( is_string( $h ) && hash_equals( $h, (string) $actual ) ) {
                        return true;
                    }
                }
                return false;
            }
            // md5 may be a single string or a list (files that changed between builds).
            $expected = is_array( $entry ) ? ( $entry['md5'] ?? [] ) : $entry;
            $actual   = (string) md5_file( $file_path );
            foreach ( (array) $expected as $h ) {
                if ( is_string( $h ) && hash_equals( $h, $actual ) ) {
                    return true;
                }
            }
        }

        return false;
    }

    /**
     * Checks if the file resides in a known safe vendor directory of a popular plugin.
     * This prevents false positives for standard libraries like Twig, CMB2, etc.
     *
     * @param string $file_path Absolute path to the file.
     * @return bool True if safe vendor path.
     */
    private function is_safe_vendor_path( $file_path ) {
        $file_path = wp_normalize_path( $file_path );
        
        $safe_vendors = [
            '/freemius/',
            '/vendor/freemius/',
            '/vendor/squizlabs/',
            '/vendor/composer/',
            '/elementor/vendor_prefixed/',
            '/elementor/vendor/',
            '/elementor-pro/vendor/',
            '/seo-by-rank-math/vendor/',
            '/seo-by-rank-math/includes/3rdparty/',
            '/woocommerce/vendor/',
            '/woocommerce/packages/',
            '/wordfence/vendor/',
            '/akismet/vendor/',
            '/wp-mail-smtp/vendor/',
            '/node_modules/', // General
            '/tests/', // General test files often contain eval/exec mocks
        ];

        foreach ( $safe_vendors as $safe_path ) {
            if ( strpos( $file_path, $safe_path ) !== false ) {
                return true;
            }
        }
        
        return false;
    }

    /**
     * Verifies a file against the official WordPress.org Checksum API to prevent false positives.
     *
     * @param string $file_path Absolute path to the file.
     * @return bool True if file matches official WP.org checksum (Safe), False otherwise.
     */
    private function verify_wporg_checksum( $file_path ) {
        if ( ! function_exists( 'get_plugin_data' ) ) {
            require_once ABSPATH . 'wp-admin/includes/plugin.php';
        }

        $file_path = wp_normalize_path( $file_path );
        $plugin_dir = wp_normalize_path( WP_PLUGIN_DIR );
        $theme_dir = wp_normalize_path( get_theme_root() );

        $type = '';
        $slug = '';
        $version = '';
        $relative_path = '';

        if ( strpos( $file_path, $plugin_dir ) === 0 ) {
            $type = 'plugin';
            $relative_to_dir = ltrim( str_replace( $plugin_dir, '', $file_path ), '/' );
            $parts = explode( '/', $relative_to_dir );
            if ( count( $parts ) < 2 ) return false;
            $slug = $parts[0];
            $relative_path = ltrim( substr( $relative_to_dir, strlen( $slug ) ), '/' );
            
            // Get version
            $plugins = get_plugins();
            foreach ( $plugins as $p_file => $p_data ) {
                if ( strpos( $p_file, $slug . '/' ) === 0 || $p_file === $slug . '.php' ) {
                    $version = isset( $p_data['Version'] ) ? $p_data['Version'] : '';
                    break;
                }
            }
        } elseif ( strpos( $file_path, $theme_dir ) === 0 ) {
            $type = 'theme';
            $relative_to_dir = ltrim( str_replace( $theme_dir, '', $file_path ), '/' );
            $parts = explode( '/', $relative_to_dir );
            if ( count( $parts ) < 2 ) return false;
            $slug = $parts[0];
            $relative_path = ltrim( substr( $relative_to_dir, strlen( $slug ) ), '/' );
            
            $theme = wp_get_theme( $slug );
            if ( $theme->exists() ) {
                $version = $theme->get('Version');
            }
        }

        if ( empty( $type ) || empty( $slug ) || empty( $version ) ) {
            return false;
        }

        $transient_key = 'nx_chk_' . substr( md5( $type . $slug . $version ), 0, 16 );
        $checksums = get_transient( $transient_key );

        if ( false === $checksums ) {
            $url = ( $type === 'plugin' ) 
                ? "https://downloads.wordpress.org/plugin-checksums/{$slug}/{$version}.json"
                : "https://downloads.wordpress.org/theme-checksums/{$slug}/{$version}.json";

            $response = wp_remote_get( $url, [ 'timeout' => 15 ] );
            
            if ( is_wp_error( $response ) ) {
                // Network error, cache for a short time
                set_transient( $transient_key, [], 15 * MINUTE_IN_SECONDS );
                return false;
            }
            
            $code = wp_remote_retrieve_response_code( $response );
            if ( $code === 404 || $code === 400 ) {
                // Not on WP.org, or a brand-new version whose list is not ready yet
                set_transient( $transient_key, [], HOUR_IN_SECONDS );
                return false;
            } elseif ( $code !== 200 ) {
                // Other server error (500, 502), cache for a short time
                set_transient( $transient_key, [], 15 * MINUTE_IN_SECONDS );
                return false;
            }

            $body = wp_remote_retrieve_body( $response );
            $data = json_decode( $body, true );
            
            if ( ! empty( $data['files'] ) ) {
                $checksums = $data['files'];
                set_transient( $transient_key, $checksums, 12 * HOUR_IN_SECONDS );
            } else {
                set_transient( $transient_key, [], 12 * HOUR_IN_SECONDS );
                return false;
            }
        }

        if ( empty( $checksums ) || ! is_array( $checksums ) ) {
            return false;
        }

        // Check against the relative path
        if ( isset( $checksums[ $relative_path ] ) ) {
            $entry = $checksums[ $relative_path ];
            if ( is_array( $entry ) && ! empty( $entry['sha256'] ) ) {
                $actual = (string) hash_file( 'sha256', $file_path );
                foreach ( (array) $entry['sha256'] as $h ) {
                    if ( is_string( $h ) && hash_equals( $h, $actual ) ) {
                        return true;
                    }
                }
                return false;
            }
            $expected = is_array( $entry ) ? ( $entry['md5'] ?? [] ) : $entry;
            $actual   = (string) md5_file( $file_path );
            foreach ( (array) $expected as $h ) {
                if ( is_string( $h ) && hash_equals( $h, $actual ) ) {
                    return true;
                }
            }
        }

        return false;
    }
}

