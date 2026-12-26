<?php
namespace Nexura_Security;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Class DB_Persistence_Analyzer
 *
 * Analyzes Database for persistent payloads:
 * - wp_options (autoloaded) injected code
 * - MySQL TRIGGERS (sophisticated persistence vector)
 */
class DB_Persistence_Analyzer {

    /**
     * Run all DB checks.
     *
     * @return array Array of findings.
     */
    public function analyze_db() {
        $findings = [];
        $findings = array_merge( $findings, $this->scan_wp_options() );
        $findings = array_merge( $findings, $this->scan_mysql_triggers() );
        return $findings;
    }

    /**
     * Scan wp_options for injected payload strings.
     *
     * @return array
     */
    private function scan_wp_options() {
        $findings = [];
        global $wpdb;

        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
        $options = $wpdb->get_results(
            "SELECT option_name, option_value FROM {$wpdb->options}
             WHERE autoload IN ('yes', 'on', 'auto', 'auto-on')
             AND option_name NOT LIKE '\\_transient%'
             AND option_name NOT LIKE '\\_site\\_transient%'"
        );

        // Ordinary text such as "operating system (Windows)" must not match: the function has to
        // receive user input, decoded data or a variable.
        $input   = '\s*\(\s*@?(?:\$\w+|(?:base64_decode|gzinflate|gzuncompress|str_rot13|hex2bin)\s*\()';
        $suspicious_patterns = [
            'base64_decode' => '/\bbase64_decode\s*\(\s*(?:\$_(?:GET|POST|REQUEST|COOKIE)|["\'][A-Za-z0-9+\/=]{40,})/i',
            'eval('         => '/(?<![\w>:])eval' . $input . '/i',
            'system('       => '/(?<![\w>:])system' . $input . '/i',
            'shell_exec('   => '/(?<![\w>:])shell_exec' . $input . '/i',
            'passthru('     => '/(?<![\w>:])passthru' . $input . '/i',
            'assert('       => '/(?<![\w>:])assert' . $input . '/i',
        ];

        foreach ( $options as $opt ) {
            if ( stripos( $opt->option_name, 'NEXURA_' ) === 0 ) {
                continue;
            }
            foreach ( $suspicious_patterns as $keyword => $regex ) {
                if ( preg_match( $regex, $opt->option_value ) ) {
                    $findings[] = [
                        'type'     => 'db_payload',
                        'option'   => $opt->option_name,
                        'evidence' => "Suspicious payload in wp_options -> {$opt->option_name} (contains: {$keyword})",
                        'risk'     => 90,
                    ];
                    break;
                }
            }
        }

        return $findings;
    }

    /**
     * Detect MySQL TRIGGERS — a sophisticated persistence mechanism.
     * Attackers use triggers to re-inject malware on DB events (INSERT/UPDATE).
     *
     * @return array
     */
    private function scan_mysql_triggers() {
        $findings = [];
        global $wpdb;

        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
        $triggers = $wpdb->get_results( 'SHOW TRIGGERS' );

        if ( empty( $triggers ) ) {
            return $findings;
        }

        foreach ( $triggers as $trigger ) {
            $name  = isset( $trigger->Trigger ) ? $trigger->Trigger : 'unknown';
            $table = isset( $trigger->Table ) ? $trigger->Table : 'unknown';
            $code  = isset( $trigger->Statement ) ? $trigger->Statement : '';
            $level = self::grade_trigger( $table, $code );
            if ( '' === $level ) {
                continue;
            }
            $findings[] = [
                'type'     => 'db_trigger',
                'option'   => $name,
                'evidence' => 'High' === $level
                    ? "Database trigger '{$name}' on table '{$table}' changes WordPress users, settings or content by itself. Attackers use this to bring malware back after cleaning."
                    : "Database trigger '{$name}' on table '{$table}'. WordPress does not create triggers, but some plugins and developers do. Remove it only if nobody on your team knows it.",
                'risk'     => 'High' === $level ? 95 : 40,
                'detail'   => wp_strip_all_tags( $code ),
            ];
        }

        return $findings;
    }

    /**
     * Judge a database trigger by what it does, not by the fact that it exists.
     *
     * @param string $table Table the trigger belongs to.
     * @param string $code  SQL that runs.
     * @return string 'High', 'Medium' or '' (belongs to another application in the same database).
     */
    public static function grade_trigger( $table, $code ) {
        global $wpdb;
        $core    = [ $wpdb->users, $wpdb->usermeta, $wpdb->options, $wpdb->posts, $wpdb->postmeta ];
        $names   = implode( '|', array_map( function ( $t ) { return preg_quote( $t, '/' ); }, $core ) );
        $on_core = in_array( strtolower( $table ), array_map( 'strtolower', $core ), true );

        $writes_core = preg_match( '/\b(?:insert\s+(?:ignore\s+)?into|replace\s+into|update|delete\s+from)\s+(?:`?\w+`?\.)?`?(?:' . $names . ')\b/i', $code );
        // Putting a fixed text into a row that WordPress is saving, e.g. SET NEW.post_content = '...'.
        $forces_value = $on_core && preg_match( '/\bNEW\s*\.\s*`?(?:option_value|meta_value|post_content|user_pass|user_email|user_login)`?\s*=/i', $code );
        $has_code     = preg_match( '/<script|<iframe|<\?php|base64_decode|\beval\s*\(|administrator|0x[0-9a-f]{40,}/i', $code );

        if ( $writes_core || $forces_value || $has_code ) {
            return 'High';
        }
        return $on_core || 0 === stripos( $table, $wpdb->prefix ) ? 'Medium' : '';
    }

    /**
     * MySQL can write its log into a PHP file inside the website: a web shell without any upload.
     *
     * @return string Path of such a log file, or ''.
     */
    public static function get_unsafe_log_path() {
        global $wpdb;
        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
        $rows = $wpdb->get_results( "SHOW GLOBAL VARIABLES WHERE Variable_name IN ('general_log_file','slow_query_log_file')" );
        foreach ( (array) $rows as $row ) {
            $path = wp_normalize_path( (string) $row->Value );
            if ( preg_match( '/\.(?:php\d?|phtml|phar|jsp|aspx?)$/i', $path ) || ( strlen( ABSPATH ) > 3 && 0 === stripos( $path, wp_normalize_path( ABSPATH ) ) ) ) {
                return $path;
            }
        }
        return '';
    }
}
