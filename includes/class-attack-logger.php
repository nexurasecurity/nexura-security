<?php
namespace Nexura_Security;

if ( ! defined( 'ABSPATH' ) ) {
    exit;
}

/**
 * Class Attack_Logger
 * Handles logging of security events and blocked attacks.
 */
class Attack_Logger {

    /**
     * Log a blocked attack or security event.
     *
     * @param string $ip_address The attacker's IP address.
     * @param string $attack_type Description of the attack type.
     * @param string $action_taken The action taken (e.g., 'Blocked', 'Locked Out').
     */
    public static function log_attack( $ip_address, $attack_type, $action_taken ) {
        global $wpdb;

        if ( empty( $ip_address ) ) {
            // Try to get IP if not provided
            $ip_address = self::get_client_ip();
        }

        if ( empty( $ip_address ) ) {
            return;
        }

        $table_name = $wpdb->prefix . 'NEXURA_attack_logs';

        // Check if table exists (in case plugin is not reactivated yet)
        $actual_table = $wpdb->get_var( $wpdb->prepare( "SHOW TABLES LIKE %s", $table_name ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
        if ( ! $actual_table || strcasecmp( $actual_table, $table_name ) !== 0 ) {
            return;
        }

        // Country from trusted local sources only (Cloudflare when really behind it, or the
        // web server's GeoIP module). No visitor IP is sent to any outside service.
        $country = ( $ip_address === self::get_client_ip() ) ? self::trusted_country_code() : '';
        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery
        $wpdb->insert(
            $table_name,
            [
                'ip_address'   => sanitize_text_field( apply_filters( 'nexura_log_ip', $ip_address ) ),
                'country'      => '' !== $country ? $country : 'Unknown',
                'attack_type'  => sanitize_text_field( $attack_type ),
                'action_taken' => sanitize_text_field( $action_taken ),
                'timestamp'    => current_time( 'mysql' ),
            ],
            [
                '%s',
                '%s',
                '%s',
                '%s',
                '%s'
            ]
        );

        // Keep table size manageable (e.g., limit to last 500 logs)
        // Cleanup happens randomly to avoid performance hit on every block
        if ( wp_rand( 1, 10 ) === 1 ) {
            self::cleanup_old_logs( $table_name );
        }
    }

    /**
     * Copies the blocks of the firewall into the attack log. The firewall runs before WordPress
     * and can only write to its own file, so without this the attack lists showed login attacks only.
     */
    public static function import_firewall_log() {
        global $wpdb;
        $uploads = wp_upload_dir( null, false );
        $file    = $uploads['basedir'] . '/nexura-security/attack_log.json';
        $since   = (int) get_option( 'NEXURA_waf_log_imported', 0 );
        if ( ! is_readable( $file ) || filemtime( $file ) <= $since ) {
            return;
        }
        $until = time() - 1; // the running second is taken next time, so no entry is lost or doubled
        $table = $wpdb->prefix . 'NEXURA_attack_logs';
        // phpcs:ignore WordPress.DB.DirectDatabaseQuery
        if ( 0 !== strcasecmp( (string) $wpdb->get_var( $wpdb->prepare( 'SHOW TABLES LIKE %s', $wpdb->esc_like( $table ) ) ), $table ) ) {
            return;
        }
        $entries = json_decode( (string) file_get_contents( $file ), true ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents
        update_option( 'NEXURA_waf_log_imported', $until, false );
        foreach ( is_array( $entries ) ? $entries : [] as $entry ) {
            $time = (int) ( $entry['time'] ?? 0 );
            if ( $time <= $since || $time > $until || empty( $entry['ip'] ) ) {
                continue;
            }
            $reason  = (string) ( $entry['reason'] ?? '' );
            $logged  = 0 === strpos( $reason, 'Monitor:' ) || 0 === strpos( $reason, '[Learning]' );
            $reason  = trim( (string) preg_replace( '/^.*\| Signals:\s*/', '', $reason ) );
            $country = strtoupper( (string) ( $entry['country'] ?? '' ) );
            // phpcs:ignore WordPress.DB.DirectDatabaseQuery
            $wpdb->insert(
                $table,
                [
                    'ip_address'   => sanitize_text_field( apply_filters( 'nexura_log_ip', (string) $entry['ip'] ) ),
                    'country'      => preg_match( '/^(?!XX|T1)[A-Z]{2}$/', $country ) ? $country : 'Unknown',
                    'attack_type'  => substr( 'Firewall: ' . sanitize_text_field( $reason ), 0, 150 ),
                    'action_taken' => $logged ? 'Logged only' : 'Blocked',
                    'timestamp'    => wp_date( 'Y-m-d H:i:s', $time ),
                ],
                [ '%s', '%s', '%s', '%s', '%s' ]
            );
        }
        self::cleanup_old_logs( $table );
    }

    /**
     * Keep only the latest 500 logs.
     */
    private static function cleanup_old_logs( $table_name ) {
        global $wpdb;
        $count = $wpdb->get_var( "SELECT COUNT(id) FROM {$table_name}" ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery, WordPress.DB.PreparedSQL.InterpolatedNotPrepared, PluginCheck.Security.DirectDB.UnescapedDBParameter
        
        if ( $count > 500 ) {
            // Delete oldest logs, keeping the newest 500
            $offset = 500;
            $wpdb->query( $wpdb->prepare( "DELETE FROM {$table_name} WHERE id NOT IN (SELECT id FROM (SELECT id FROM {$table_name} ORDER BY id DESC LIMIT %d) foo)", $offset ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery, WordPress.DB.PreparedSQL.InterpolatedNotPrepared, PluginCheck.Security.DirectDB.UnescapedDBParameter
        }
    }

    /**
     * Get client IP safely. Only trusts CF-Connecting-IP when REMOTE_ADDR is a verified Cloudflare IP.
     */
    public static function get_client_ip() {
        $remote_addr = isset( $_SERVER['REMOTE_ADDR'] ) ? sanitize_text_field( wp_unslash( $_SERVER['REMOTE_ADDR'] ) ) : '127.0.0.1';
        if ( ! filter_var( $remote_addr, FILTER_VALIDATE_IP ) ) {
            return '127.0.0.1';
        }

        if ( ! empty( $_SERVER['HTTP_CF_CONNECTING_IP'] ) && self::is_trusted_cloudflare_ip( $remote_addr ) ) {
            $cf_ip = sanitize_text_field( wp_unslash( $_SERVER['HTTP_CF_CONNECTING_IP'] ) );
            if ( filter_var( $cf_ip, FILTER_VALIDATE_IP ) ) {
                return $cf_ip;
            }
        }

        // Reverse proxy on the same server (nginx -> Apache, Varnish, LiteSpeed, many
        // managed hosts): every visitor arrives as 127.0.0.1. Without this, one attacker
        // locks out everyone (admin included) and the firewall bans the whole site.
        // Loopback cannot be faked by a remote client, so its forwarded headers are safe.
        // Extra proxies (load balancers) can be added with the 'nexura_trusted_proxies' filter.
        if ( self::is_trusted_proxy( $remote_addr ) ) {
            if ( ! empty( $_SERVER['HTTP_X_FORWARDED_FOR'] ) ) {
                // Right-most entry was added by our own proxy; left-most is client-controlled.
                $chain = array_reverse( array_map( 'trim', explode( ',', sanitize_text_field( wp_unslash( $_SERVER['HTTP_X_FORWARDED_FOR'] ) ) ) ) );
                foreach ( $chain as $hop ) {
                    if ( filter_var( $hop, FILTER_VALIDATE_IP ) && ! self::is_trusted_proxy( $hop ) ) {
                        return $hop;
                    }
                }
            }
            $real = isset( $_SERVER['HTTP_X_REAL_IP'] ) ? trim( sanitize_text_field( wp_unslash( $_SERVER['HTTP_X_REAL_IP'] ) ) ) : '';
            if ( $real && filter_var( $real, FILTER_VALIDATE_IP ) && ! self::is_trusted_proxy( $real ) ) {
                return $real;
            }
        }

        return $remote_addr;
    }

    /**
     * Two-letter country code of the current visitor from sources a visitor cannot fake, or ''.
     */
    public static function trusted_country_code() {
        $remote = isset( $_SERVER['REMOTE_ADDR'] ) ? sanitize_text_field( wp_unslash( $_SERVER['REMOTE_ADDR'] ) ) : '';
        $candidates = [];
        if ( ! empty( $_SERVER['HTTP_CF_IPCOUNTRY'] ) && $remote && self::is_trusted_cloudflare_ip( $remote ) ) {
            $candidates[] = sanitize_text_field( wp_unslash( $_SERVER['HTTP_CF_IPCOUNTRY'] ) );
        }
        foreach ( [ 'GEOIP_COUNTRY_CODE', 'MM_COUNTRY_CODE', 'GEOIP2_COUNTRY_CODE', 'COUNTRY_CODE' ] as $var ) {
            if ( ! empty( $_SERVER[ $var ] ) ) {
                $candidates[] = sanitize_text_field( wp_unslash( $_SERVER[ $var ] ) );
            }
        }
        foreach ( $candidates as $code ) {
            $code = strtoupper( preg_replace( '/[^A-Za-z]/', '', (string) $code ) );
            if ( 2 === strlen( $code ) && 'XX' !== $code && 'T1' !== $code ) {
                return $code;
            }
        }
        return '';
    }

    /**
     * Loopback, or an address listed through the 'nexura_trusted_proxies' filter.
     */
    public static function is_trusted_proxy( $ip ) {
        if ( '127.0.0.1' === $ip || '::1' === $ip ) {
            return true;
        }
        $list = apply_filters( 'nexura_trusted_proxies', [] );
        return is_array( $list ) && in_array( $ip, $list, true );
    }

    /**
     * Checks whether an IP belongs to Cloudflare's published IP ranges (synced file + official fallback).
     */
    private static function is_trusted_cloudflare_ip( $ip ) {
        static $cf_ranges = null;
        if ( null === $cf_ranges ) {
            $cf_ranges = [];
            if ( function_exists( 'wp_upload_dir' ) ) {
                $upload_dir = wp_upload_dir();
                $paths = [
                    $upload_dir['basedir'] . '/nexura-security/cloudflare-ips.php',
                    $upload_dir['basedir'] . '/nexura-logs/cloudflare-ips.php',
                ];
                foreach ( $paths as $cf_file ) {
                    if ( file_exists( $cf_file ) ) {
                        $loaded = include $cf_file;
                        if ( is_array( $loaded ) && ! empty( $loaded ) ) {
                            $cf_ranges = $loaded;
                            break;
                        }
                    }
                }
            }
            if ( empty( $cf_ranges ) ) {
                // Official Cloudflare IPv4 + IPv6 fallback ranges
                $cf_ranges = [
                    '173.245.48.0/20', '103.21.244.0/22', '103.22.200.0/22', '103.31.4.0/22',
                    '141.101.64.0/18', '108.162.192.0/18', '190.93.240.0/20', '188.114.96.0/20',
                    '197.234.240.0/22', '198.41.128.0/17', '162.158.0.0/15', '104.16.0.0/13',
                    '104.24.0.0/14', '172.64.0.0/13', '131.0.72.0/22',
                    '2400:cb00::/32', '2606:4700::/32', '2803:f800::/32', '2405:b500::/32',
                    '2405:8100::/32', '2a06:98c0::/29', '2c0f:f248::/32',
                ];
            }
        }

        foreach ( $cf_ranges as $cidr ) {
            if ( self::ip_in_cidr( $ip, $cidr ) ) {
                return true;
            }
        }
        return false;
    }

    /**
     * CIDR match supporting both IPv4 and IPv6.
     */
    private static function ip_in_cidr( $ip, $cidr ) {
        if ( strpos( $cidr, '/' ) === false ) {
            return $ip === $cidr;
        }
        list( $subnet, $mask ) = explode( '/', $cidr, 2 );
        $ip_bin     = @inet_pton( $ip );
        $subnet_bin = @inet_pton( $subnet );
        if ( false === $ip_bin || false === $subnet_bin || strlen( $ip_bin ) !== strlen( $subnet_bin ) ) {
            return false;
        }
        $mask = (int) $mask;
        $full_bytes = (int) floor( $mask / 8 );
        $rem_bits   = $mask % 8;

        if ( $full_bytes > 0 && substr( $ip_bin, 0, $full_bytes ) !== substr( $subnet_bin, 0, $full_bytes ) ) {
            return false;
        }
        if ( $rem_bits > 0 ) {
            $byte_mask = ( 0xFF << ( 8 - $rem_bits ) ) & 0xFF;
            if ( ( ord( $ip_bin[ $full_bytes ] ) & $byte_mask ) !== ( ord( $subnet_bin[ $full_bytes ] ) & $byte_mask ) ) {
                return false;
            }
        }
        return true;
    }
}
