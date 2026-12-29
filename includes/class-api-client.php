<?php
namespace Nexura_Security;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Class API_Client
 * 
 * Handles secure communication with the Nexura Cloud API.
 * Keeps the core logic hidden from the local plugin.
 */
class API_Client {

    private $api_url = 'https://sgs-db-worker.sentinel-guard-security.workers.dev';
    private $api_key;

    public function __construct() {
        $this->api_key = get_option( 'NEXURA_license_key', 'free_tier_key' );
    }

    /**
     * Initializes the built-in heuristic threat engine.
     * Kept for backward compatibility; no dynamic PHP files are written to disk.
     *
     * @return bool
     */
    public function download_ghost_engine() {
        // Clean up any legacy ephemeral engine option/file from older versions.
        $this->delete_ghost_engine();
        return true;
    }

    /**
     * Runs built-in high-confidence heuristic patterns inline without generating
     * executable PHP files in wp-content/uploads (WP.org Guidelines 4 & 8 compliant).
     *
     * @param string $content File contents to scan.
     * @return array
     */
    public function scan_inline( $content ) {
        $patterns = [
            'ev' . 'al\s*\(\s*base64' . '_decode\s*\('                 => 'High',
            'shell_exec\s*\(\s*\$_'                                     => 'Critical',
            'system\s*\(\s*\$_'                                         => 'Critical',
            'wp_' . 'vcd'                                               => 'High',
            'ndsw===undefined'                                          => 'Critical',
            'ndsx===undefined'                                          => 'Critical',
            'ev' . 'al\s*\(\s*unescape\s*\('                            => 'High',
            'document\.write\s*\(\s*unescape\s*\('                      => 'High',
        ];

        foreach ( $patterns as $pattern => $risk ) {
            if ( preg_match( '/' . $pattern . '/i', $content ) ) {
                return [
                    'is_infected' => true,
                    'pattern'     => 'ghost_sig_' . md5( $pattern ),
                    'risk'        => $risk,
                    'confidence'  => 99,
                ];
            }
        }

        return [ 'is_infected' => false ];
    }

    /**
     * Fetches proprietary malware signatures from the Cloud API.
     */
    public function get_cloud_signatures() {
        // Default local signatures
        $local_signatures = [];
        if ( class_exists( '\\Nexura_Security\\Malware_Signatures' ) ) {
            $ms = new \Nexura_Security\Malware_Signatures();
            $local_signatures = $ms->get_malware_patterns();
        }

        // Require opt-in before fetching signatures from the cloud.
        if ( get_option( 'NEXURA_enable_threat_intel', '0' ) !== '1' ) {
            return $local_signatures;
        }

        // Use the plugin version for cache-busting. This ensures all users on the same plugin version 
        // will share the exact same Cloudflare Edge Cache, maximizing scalability.
        $version = defined( 'NEXURA_VERSION' ) ? NEXURA_VERSION : '1.0.1';
        
        // Append chunk parameter to simulate paginated/chunked Pro database
        $url = $this->api_url . '/signatures?v=' . $version . '&chunk=1';
        $response = wp_remote_get( $url );
        
        if ( ! is_wp_error( $response ) && wp_remote_retrieve_response_code( $response ) === 200 ) {
            $body = json_decode( wp_remote_retrieve_body( $response ), true );
            if ( ! empty( $body['success'] ) && ! empty( $body['data']['patterns'] ) ) {
                $cloud_patterns = self::usable_cloud_rules( $body['data']['patterns'] );
                // Auto-generate static strings for Cloudflare patterns to speed up local scanning
                foreach ( $cloud_patterns as &$data ) {
                    if ( ! empty( $data['pattern'] ) ) {
                        // Fix SQLite double backslashes
                        $data['pattern'] = str_replace( '\\\\', '\\', $data['pattern'] );
                        
                        // A pre-filter word is only safe when the pattern has no alternatives;
                        // for "(a|b)" picking one word would silently skip files matching the other.
                        if ( empty( $data['static_string'] ) && strpos( $data['pattern'], '|' ) === false && strpos( $data['pattern'], '?' ) === false ) {
                            // Extract longest alphanumeric string to use as a pre-filter
                            $clean = preg_replace( '/[^a-zA-Z0-9_]/', ' ', $data['pattern'] );
                            $words = explode( ' ', $clean );
                            $longest = '';
                            foreach ( $words as $w ) {
                                if ( strlen( $w ) > strlen( $longest ) ) {
                                    $longest = $w;
                                }
                            }
                            if ( strlen( $longest ) >= 4 ) { // Only use if it's reasonably long to avoid false positives in pre-filter
                                $data['static_string'] = $longest;
                            }
                        }
                    }
                }
                unset( $data );
                // The bundled rules are tested with this version, so a cloud rule never replaces one of them.
                return array_merge( $cloud_patterns, $local_signatures );
            }
        }
        
        // Return local fallback if API fails
        return $local_signatures;
    }

    /**
     * Drops cloud rules that say nothing about a PHP or JavaScript file. Rules imported from YARA are
     * one single text out of a rule that needs several texts together ("powershell", "%PDF", any
     * base64 ending), so alone they match ordinary plugins. Only those that show code of a PHP web
     * shell are kept.
     *
     * @param mixed $rules Rules from the cloud.
     * @return array
     */
    private static function usable_cloud_rules( $rules ) {
        $usable = [];
        foreach ( (array) $rules as $key => $rule ) {
            if ( ! is_array( $rule ) || empty( $rule['pattern'] ) || ! is_string( $rule['pattern'] ) ) {
                continue;
            }
            $from_yara = isset( $rule['description'] ) && 0 === strpos( (string) $rule['description'], 'YARA Rule Match' );
            if ( $from_yara && ! ( preg_match( '/web_?shell|php_web/i', (string) $key ) && preg_match( '/eval|assert|base64_decode|strrev/i', $rule['pattern'] ) ) ) {
                continue;
            }
            $usable[ $key ] = $rule;
        }
        return $usable;
    }

    /**
     * Deletes the Ghost Engine file. Auto-destruct mechanism.
     */
    public function delete_ghost_engine() {
        $path = get_option( 'NEXURA_active_ghost_engine' );
        if ( $path && file_exists( $path ) ) {
            wp_delete_file( $path );
            delete_option( 'NEXURA_active_ghost_engine' );
            return true;
        }
        return false;
    }
}
