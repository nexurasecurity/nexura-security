<?php
namespace Nexura_Security;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Class File_Integrity
 * 
 * Handles baseline hashing and File Integrity Monitoring (FIM).
 */
class File_Integrity {

    private $baseline_file;

    public function __construct() {
        $upload_dir = wp_upload_dir();
        $this->baseline_file = trailingslashit( $upload_dir['basedir'] ) . 'nexura-logs/fim-baseline.json';
        $this->ensure_dir();
    }

    private function ensure_dir() {
        $dir = dirname( $this->baseline_file );
        if ( ! file_exists( $dir ) ) {
            wp_mkdir_p( $dir );
            file_put_contents( $dir . '/.htaccess', "Deny from all\n" );
            file_put_contents( $dir . '/index.php', "<?php\n// Silence is golden.\n" );
        }
    }

    /** Option that remembers how far the running check is. */
    const STATE = 'NEXURA_fim_state';

    /** Set after an update from an old version: the next daily run records a new baseline. */
    const REBUILD = 'NEXURA_fim_rebuild';

    /**
     * Folders and files that are watched.
     *
     * @return string[]
     */
    private function get_targets() {
        return array_merge(
            [
                ABSPATH . 'wp-admin',
                ABSPATH . WPINC,
                WP_PLUGIN_DIR,
                get_theme_root(),
                defined( 'WPMU_PLUGIN_DIR' ) ? WPMU_PLUGIN_DIR : WP_CONTENT_DIR . '/mu-plugins',
            ],
            glob( ABSPATH . '*.php' ) ?: [],
            glob( ABSPATH . '*.js' ) ?: [],
            glob( ABSPATH . '.htaccess' ) ?: [],
            // Drop-ins like advanced-cache.php, object-cache.php, db.php
            glob( WP_CONTENT_DIR . '/*.php' ) ?: []
        );
    }

    /**
     * Only files that can run code are watched.
     *
     * @param string $path File path.
     * @return bool
     */
    public static function is_watched( $path ) {
        return in_array( strtolower( (string) pathinfo( $path, PATHINFO_EXTENSION ) ), [ 'php', 'js' ], true ) || '.htaccess' === basename( $path );
    }

    public function has_baseline() {
        return file_exists( $this->baseline_file );
    }

    /**
     * Loads the baseline. Older versions stored Windows paths with mixed slashes.
     *
     * @return array|null Path => hash, or null when it is missing or damaged.
     */
    private function load_baseline() {
        $data = $this->has_baseline() ? json_decode( (string) file_get_contents( $this->baseline_file ), true ) : null;
        if ( ! is_array( $data ) ) {
            return null;
        }
        $clean = [];
        foreach ( $data as $path => $hash ) {
            $clean[ wp_normalize_path( (string) $path ) ] = $hash;
        }
        return $clean;
    }

    /**
     * Saves the baseline in one move, so a stopped request never leaves a half file behind.
     */
    private function save_baseline( array $hashes ) {
        $temp = $this->baseline_file . '.' . wp_generate_password( 6, false ) . '.json';
        $json = wp_json_encode( $hashes, JSON_PARTIAL_OUTPUT_ON_ERROR );
        if ( ! $json || strlen( $json ) !== @file_put_contents( $temp, $json ) ) { // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged
            wp_delete_file( $temp );
            return false;
        }
        // phpcs:ignore WordPress.WP.AlternativeFunctions.rename_rename, WordPress.PHP.NoSilencedErrors.Discouraged
        if ( @rename( $temp, $this->baseline_file ) ) {
            return true;
        }
        wp_delete_file( $temp );
        return false !== file_put_contents( $this->baseline_file, $json );
    }

    private function work_file( $id ) {
        return dirname( $this->baseline_file ) . '/fim-work-' . sanitize_key( $id ) . '.json';
    }

    private function append_hashes( $id, array $hashes ) {
        $lines = '';
        foreach ( $hashes as $path => $hash ) {
            $lines .= $hash . ' ' . $path . "\n";
        }
        if ( '' !== $lines ) {
            file_put_contents( $this->work_file( $id ), $lines, FILE_APPEND | LOCK_EX );
        }
    }

    private function read_hashes( $id ) {
        $hashes = [];
        $file   = $this->work_file( $id );
        foreach ( file_exists( $file ) ? file( $file, FILE_IGNORE_NEW_LINES ) : [] as $line ) {
            if ( strlen( $line ) > 65 && ' ' === $line[64] ) {
                $hashes[ substr( $line, 65 ) ] = substr( $line, 0, 64 );
            }
        }
        return $hashes;
    }

    private function load_state() {
        wp_cache_delete( self::STATE, 'options' );
        $state = get_option( self::STATE, [] );
        return is_array( $state ) && ! empty( $state['id'] ) ? $state : null;
    }

    /**
     * Starts recording a baseline or a check. Continue it with step().
     *
     * @param string $mode   'baseline' or 'check'.
     * @param string $source 'manual' or 'cron'.
     */
    public function start( $mode, $source = 'manual' ) {
        $this->cancel();
        foreach ( glob( dirname( $this->baseline_file ) . '/fim-*.json' ) ?: [] as $old ) {
            // Leftovers of runs that were stopped. The baseline itself and new files stay.
            if ( $old !== $this->baseline_file && preg_match( '/^fim-(?:work-|baseline\.json\.)/', basename( $old ) ) && filemtime( $old ) < time() - DAY_IN_SECONDS ) {
                wp_delete_file( $old );
            }
        }
        update_option(
            self::STATE,
            [
                'id'      => strtolower( wp_generate_password( 10, false ) ),
                'mode'    => $mode,
                'source'  => $source,
                'phase'   => 'hash',
                'walk'    => Folder_Walker::start( $this->get_targets() ),
                'files'   => 0,
                'tries'   => 0,
                'touched' => time(),
            ],
            false
        );
    }

    /**
     * Stops a running check.
     */
    public function cancel() {
        $state = $this->load_state();
        if ( $state ) {
            wp_delete_file( $this->work_file( $state['id'] ) );
            delete_option( self::STATE );
        }
    }

    /**
     * @return array|null Mode, source and last activity of the running check.
     */
    public function running() {
        return $this->load_state();
    }

    /**
     * Continues the running baseline or check.
     *
     * @param float $seconds Time budget.
     * @return array 'status' => 'processing' with 'files', or the final result.
     */
    public function step( $seconds ) {
        $state = $this->load_state();
        if ( ! $state ) {
            return [ 'error' => 'The check was stopped. Please start it again.' ];
        }
        $id       = $state['id'];
        $deadline = microtime( true ) + $seconds;
        $save     = function () use ( &$state, $id ) {
            $current = $this->load_state();
            if ( ! $current || $current['id'] !== $id ) {
                return false; // another check was started meanwhile
            }
            $state['touched'] = time();
            update_option( self::STATE, $state, false );
            return true;
        };

        $state['tries']++;
        if ( $state['tries'] > 5 ) {
            $this->cancel();
            return [ 'error' => 'The check could not finish on this server.' ];
        }
        $save();

        if ( 'hash' === $state['phase'] ) {
            $hashes = [];
            $done   = Folder_Walker::run(
                $state['walk'],
                function ( $file ) use ( &$hashes, &$state ) {
                    if ( self::is_watched( $file ) ) {
                        $hash = hash_file( 'sha256', $file );
                        if ( $hash ) {
                            $hashes[ $file ] = $hash;
                            $state['files']++;
                        }
                    }
                },
                $deadline
            );
            $this->append_hashes( $id, $hashes );
            $state['tries'] = 0;
            if ( $done ) {
                $state['phase'] = 'finish';
                $state['walk']  = [];
            }
            if ( ! $save() ) {
                return [ 'error' => 'Another check was started.' ];
            }
            if ( ! $done || microtime( true ) >= $deadline ) {
                return [ 'status' => 'processing', 'files' => $state['files'] ];
            }
        }

        if ( 'finish' === $state['phase'] ) {
            $current = $this->read_hashes( $id );
            if ( 'baseline' === $state['mode'] ) {
                $saved = $current && $this->save_baseline( $current );
                $this->cancel();
                if ( $saved ) {
                    delete_option( self::REBUILD );
                    delete_option( 'NEXURA_fim_last_changes' );
                }
                return [
                    'success' => $saved,
                    'message' => $saved ? 'Baseline generated with ' . count( $current ) . ' files.' : 'Failed to save baseline.',
                ];
            }

            $baseline = $this->load_baseline();
            if ( null === $baseline ) {
                $this->cancel();
                return [ 'error' => 'No baseline found. Please generate one first.' ];
            }
            $state['result']  = [
                'added'    => array_map( 'strval', array_keys( array_diff_key( $current, $baseline ) ) ),
                'modified' => array_map( 'strval', array_keys( array_diff_assoc( array_intersect_key( $current, $baseline ), $baseline ) ) ),
                'deleted'  => array_map( 'strval', array_keys( array_diff_key( $baseline, $current ) ) ),
            ];
            $state['pending'] = array_merge( $state['result']['added'], $state['result']['modified'] );
            $state['official'] = [];
            $state['phase']   = 'verify';
            unset( $current, $baseline );
            if ( ! $save() ) {
                return [ 'error' => 'Another check was started.' ];
            }
        }

        // A changed file that is identical to the official WordPress.org copy is a normal update.
        $scanner = new Scanner();
        while ( $state['pending'] ) {
            if ( microtime( true ) >= $deadline ) {
                $state['tries'] = 0;
                $save();
                return [ 'status' => 'processing', 'files' => $state['files'] ];
            }
            $path = array_pop( $state['pending'] );
            if ( $this->is_known_good( $path, $scanner ) ) {
                $state['official'][] = $path;
            }
        }

        $result = $state['result'];
        if ( $state['official'] ) {
            $current  = $this->read_hashes( $id );
            $baseline = (array) $this->load_baseline();
            foreach ( $state['official'] as $path ) {
                $baseline[ $path ] = $current[ $path ];
            }
            $this->save_baseline( $baseline );
            $result['added']    = array_values( array_diff( $result['added'], $state['official'] ) );
            $result['modified'] = array_values( array_diff( $result['modified'], $state['official'] ) );
        }
        $result['verified'] = count( $state['official'] );
        $this->cancel();
        $this->remember( $result );
        return $result;
    }

    /**
     * Files that WordPress.org or this plugin wrote.
     */
    private function is_known_good( $path, $scanner ) {
        if ( 'nexura-waf-bootstrap.php' === basename( $path ) ) {
            return File_Verifier::is_safe_firewall_loader( $path );
        }
        $root = wp_normalize_path( ABSPATH );
        static $core = null;
        if ( null === $core ) {
            if ( ! function_exists( 'get_core_checksums' ) ) {
                require_once ABSPATH . 'wp-admin/includes/update.php';
            }
            global $wp_version;
            $core = get_core_checksums( $wp_version, get_locale() );
            $core = is_array( $core ) ? $core : [];
        }
        $relative = 0 === strpos( $path, $root ) ? substr( $path, strlen( $root ) ) : '';
        if ( isset( $core[ $relative ] ) && md5_file( $path ) === $core[ $relative ] ) {
            return true;
        }
        return $scanner->is_official_file( $path ); // plugins and themes, wherever they are stored
    }

    /**
     * Adds the result to the history, once per set of changes.
     */
    private function remember( array &$result ) {
        $total         = count( $result['added'] ) + count( $result['modified'] ) + count( $result['deleted'] );
        $fingerprint   = $total ? md5( wp_json_encode( [ $result['added'], $result['modified'], $result['deleted'] ] ) ) : '';
        $result['new'] = $total > 0 && get_option( 'NEXURA_fim_last_changes', '' ) !== $fingerprint;
        update_option( 'NEXURA_fim_last_changes', $fingerprint, false );
        if ( ! $result['new'] ) {
            return;
        }
        $history = get_option( 'NEXURA_fim_history', [] );
        $history = is_array( $history ) ? $history : [];
        array_unshift( $history, [
            'time'     => current_time( 'mysql' ),
            'added'    => count( $result['added'] ),
            'modified' => count( $result['modified'] ),
            'deleted'  => count( $result['deleted'] ),
        ] );
        update_option( 'NEXURA_fim_history', array_slice( $history, 0, 50 ), false );
    }

    /**
     * Records the baseline in one go.
     *
     * @return array Result message.
     */
    public function generate_baseline() {
        $this->start( 'baseline' );
        return $this->run_to_end();
    }

    /**
     * Compares current files against the baseline in one go.
     *
     * @return array List of added, modified, or deleted files.
     */
    public function check_integrity() {
        if ( null === $this->load_baseline() ) {
            return [ 'error' => $this->has_baseline() ? 'Baseline data is corrupt.' : 'No baseline found. Please generate one first.' ];
        }
        $this->start( 'check' );
        return $this->run_to_end();
    }

    private function run_to_end() {
        do {
            $result = $this->step( 30 );
        } while ( isset( $result['status'] ) );
        return $result;
    }

    /**
     * Refreshes the baseline for one updated folder: open, add (several times), close.
     */
    public function open_refresh( $path ) {
        wp_delete_file( $this->work_file( 'refresh-' . md5( $path ) ) );
    }

    public function add_refresh( $path, array $hashes ) {
        if ( $this->has_baseline() ) {
            $this->append_hashes( 'refresh-' . md5( $path ), $hashes );
        }
    }

    public function close_refresh( $path ) {
        $id       = 'refresh-' . md5( $path );
        $baseline = $this->load_baseline();
        if ( null !== $baseline ) {
            $folder = untrailingslashit( wp_normalize_path( $path ) );
            foreach ( $baseline as $file => $hash ) {
                if ( $file === $folder || 0 === strpos( $file, $folder . '/' ) ) {
                    unset( $baseline[ $file ] );
                }
            }
            $this->save_baseline( array_merge( $baseline, $this->read_hashes( $id ) ) );

            // A daily check that is halfway has read some of these files before the update.
            $state = $this->load_state();
            if ( $state && 'cron' === $state['source'] ) {
                $this->start( $state['mode'], 'cron' );
            }
        }
        wp_delete_file( $this->work_file( $id ) );
    }

    /**
     * Checks core file integrity using a static hash map.
     * Designed for the Free version as a fast, localized check.
     *
     * @return array List of tampered core files.
     */
    public function check_core_integrity() {
        global $wp_version;
        if ( ! function_exists( 'get_core_checksums' ) ) {
            require_once ABSPATH . 'wp-admin/includes/update.php';
        }

        $checksums = function_exists( 'get_core_checksums' ) ? get_core_checksums( $wp_version, get_locale() ) : false;
        if ( ! is_array( $checksums ) || empty( $checksums ) ) {
            return [];
        }

        $core_files = [ 'index.php', 'wp-load.php', 'wp-settings.php', 'wp-login.php' ];
        $tampered_files = [];

        foreach ( $core_files as $filename ) {
            if ( ! isset( $checksums[ $filename ] ) ) {
                continue;
            }
            $file_path = ABSPATH . $filename;
            if ( file_exists( $file_path ) ) {
                $actual_hash = md5_file( $file_path );
                if ( $actual_hash !== $checksums[ $filename ] ) {
                    $tampered_files[] = $filename;
                }
            } else {
                $tampered_files[] = $filename . ' (Missing)';
            }
        }

        if ( ! empty( $tampered_files ) ) {
            update_option( 'NEXURA_core_tamper_alert', $tampered_files, false );
        } else {
            delete_option( 'NEXURA_core_tamper_alert' );
        }

        return $tampered_files;
    }
}
