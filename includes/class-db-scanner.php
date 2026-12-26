<?php
namespace Nexura_Security;

if ( ! defined( 'ABSPATH' ) ) {
    exit;
}

/**
 * DB Scanner for detecting hidden administrators and malicious configurations.
 */
class DB_Scanner {

    /**
     * Scans for ghost administrators and suspicious admin accounts.
     */
    public function scan_hidden_admins() {
        global $wpdb;
        $findings = [];

        $meta_key = $wpdb->get_blog_prefix() . 'capabilities';
        
        // phpcs:ignore WordPress.DB.DirectDatabaseQuery
        $admins = $wpdb->get_results( $wpdb->prepare(
            "SELECT user_id, meta_value FROM {$wpdb->usermeta} WHERE meta_key = %s AND meta_value LIKE %s",
            $meta_key,
            '%administrator%'
        ) );

        foreach ( $admins as $admin ) {
            $user = get_userdata( $admin->user_id );
            if ( ! $user ) {
                $findings[] = [
                    'pattern'     => 'Ghost Admin (ID: ' . $admin->user_id . ')',
                    'risk'        => 'High',
                    'description' => 'User has administrator capabilities in usermeta but does not exist in wp_users.',
                    'confidence'  => 100,
                    'line_number' => 0
                ];
            } else {
                if ( preg_match( '/(?:hacker|exploit|pwned|tempmail|10minutemail)/i', $user->user_email ) ) {
                    $findings[] = [
                        'pattern'     => 'Suspicious Admin Email (ID: ' . $admin->user_id . ')',
                        'risk'        => 'High',
                        'description' => 'Administrator has a highly suspicious email address.',
                        'confidence'  => 90,
                        'line_number' => 0
                    ];
                }
            }
        }

        return $findings;
    }

    /**
     * Scans options table for malicious redirects and injected scripts.
     */
    public function scan_malicious_options() {
        global $wpdb;
        $findings = [];

        // Check common site URLs for redirects
        $options_to_check = ['siteurl', 'home'];
        foreach ( $options_to_check as $opt ) {
            $val = get_option( $opt );
            
            // Only flag a DIFFERENT domain than the one this page is served from. Port numbers and
            // "www." do not matter: localhost:8080 and www.example.com are the same site.
            $current_host = isset( $_SERVER['HTTP_HOST'] ) ? sanitize_text_field( wp_unslash( $_SERVER['HTTP_HOST'] ) ) : '';
            $current_host = preg_replace( '/^www\.|:\d+$/', '', strtolower( $current_host ) );
            $stored_host  = preg_replace( '/^www\./', '', strtolower( (string) wp_parse_url( $val, PHP_URL_HOST ) ) );
            
            $is_different_domain = '' !== $stored_host && '' !== $current_host && $stored_host !== $current_host;
            
            // A foreign domain with a typical malware name is a stronger sign.
            $c99 = 'c' . '99';
            $r57 = 'r' . '57';
            $has_malware_keyword = $is_different_domain && preg_match( '/(?:spam|phishing|malware|' . $c99 . '|' . $r57 . '|backdoor|webshell)/i', $val );
            
            if ( $is_different_domain || $has_malware_keyword ) {
                $risk = $has_malware_keyword ? 'High' : 'Medium';
                $findings[] = [
                    'pattern'     => 'Malicious Redirect in "' . $opt . '"',
                    'risk'        => $risk,
                    'description' => 'The ' . $opt . ' option points to a different domain (' . esc_html( $stored_host ) . ') which may indicate a redirect hijack.',
                    'confidence'  => 85,
                    'line_number' => 0
                ];
            }
        }

        return $findings;
    }

    /**
     * Scans option values for injected scripts and hidden frames.
     */
    public function scan_options_for_injections() {
        global $wpdb;
        $findings = [];
        $last_id  = 0;
        do {
            // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
            $rows = $wpdb->get_results( $wpdb->prepare( "SELECT option_id, option_name, option_value FROM {$wpdb->options} WHERE option_id > %d ORDER BY option_id ASC LIMIT 200", $last_id ) );
            foreach ( $rows as $opt ) {
                $last_id = (int) $opt->option_id;
                $found   = Scanner::inspect_option( $opt->option_name, $opt->option_value );
                if ( $found ) {
                    $findings[] = $this->content_finding( $found, 'Option: ' . $opt->option_name );
                }
            }
        } while ( count( $rows ) === 200 );

        return $findings;
    }

    /**
     * Turns an inspector result into a finding. The names match those of the main scanner.
     *
     * @param array  $found Result of Content_Inspector::inspect().
     * @param string $where Where it was found.
     * @return array
     */
    private function content_finding( $found, $where ) {
        $high = 'High' === $found['severity'];
        return [
            'pattern'     => ( $high ? 'Injected Code' : 'Script to Review' ) . ' in ' . $where,
            'risk'        => $found['severity'],
            'description' => ( $high ? 'Dangerous code found' : 'A script from a website we do not know. It is fine if you added it yourself' ) . ' (' . $found['check'] . ( '' !== $found['detail'] ? ': ' . $found['detail'] : '' ) . ').',
            'confidence'  => $high ? 90 : 50,
            'line_number' => 0
        ];
    }

    /**
     * Scans posts and pages for malicious iframes and injected JS.
     */
    public function scan_posts_for_injections() {
        global $wpdb;
        $findings = [];

        $last_id = 0;
        do {
            // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
            $rows = $wpdb->get_results( $wpdb->prepare( "SELECT ID, post_content FROM {$wpdb->posts} WHERE post_status = 'publish' AND ID > %d ORDER BY ID ASC LIMIT 200", $last_id ) );
            foreach ( $rows as $post ) {
                $last_id = (int) $post->ID;
                $found   = Content_Inspector::inspect( $post->post_content );
                if ( $found ) {
                    $findings[] = $this->content_finding( $found, 'Post ID ' . $post->ID . ': ' . $found['check'] );
                }
            }
        } while ( count( $rows ) === 200 );

        return $findings;
    }

    /**
     * Finds code hidden in the database server itself, which survives a normal file clean-up.
     */
    public function scan_database_persistence() {
        global $wpdb;
        $findings = [];
        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
        foreach ( (array) $wpdb->get_results( 'SHOW TRIGGERS' ) as $trigger ) {
            $level = DB_Persistence_Analyzer::grade_trigger( $trigger->Table, $trigger->Statement );
            if ( '' === $level ) {
                continue;
            }
            $findings[] = [
                'pattern'     => 'Database Trigger: ' . $trigger->Trigger,
                'risk'        => $level,
                'description' => 'High' === $level
                    ? 'This trigger on table ' . $trigger->Table . ' changes WordPress users, settings or content by itself. Attackers use it to bring malware back after cleaning. Remove it in Reinfection Guard.'
                    : 'A trigger exists on table ' . $trigger->Table . '. WordPress does not create triggers, but some plugins do. It is fine if you or your developer added it.',
                'confidence'  => 'High' === $level ? 90 : 40,
                'line_number' => 0,
            ];
        }
        $log = DB_Persistence_Analyzer::get_unsafe_log_path();
        if ( '' !== $log ) {
            $findings[] = [
                'pattern'     => 'Database Log Inside Website',
                'risk'        => 'High',
                'description' => 'The database server writes its log to ' . $log . '. Attackers use this to create a web shell. Ask your host to reset general_log_file and slow_query_log_file.',
                'confidence'  => 85,
                'line_number' => 0,
            ];
        }
        return $findings;
    }

    /**
     * Runs all advanced DB scans.
     *
     * @param bool $include_content Also read posts and options. The full scan does that in batches.
     */
    public function run_advanced_db_scan( $include_content = true ) {
        $findings = [];
        $findings = array_merge( $findings, $this->scan_hidden_admins() );
        $findings = array_merge( $findings, $this->scan_malicious_options() );
        $findings = array_merge( $findings, $this->scan_database_persistence() );
        if ( $include_content ) {
            $findings = array_merge( $findings, $this->scan_options_for_injections(), $this->scan_posts_for_injections() );
        }
        return array_values( array_filter( $findings, function ( $finding ) {
            return ! Scanner::is_whitelisted_db_item( $finding['pattern'] );
        } ) );
    }
}
