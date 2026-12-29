<?php
namespace Nexura_Security;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Class Login_Security
 * 
 * Handles global 2FA enforcement by role and grace period logic.
 */
class Login_Security {

    public function init() {
        add_action( 'wp_login', [ $this, 'enforce_2fa_policy' ], 5, 2 );
        add_action( 'wp_login', [ $this, 'record_last_login' ], 10, 2 );
        add_action( 'admin_init', [ $this, 'check_grace_period_enforcement' ] );
        add_action( 'admin_init', [ $this, 'update_db_schema' ] );
        add_action( 'admin_init', [ $this, 'cleanup_recaptcha_logs' ] );

        // Add Last Login column if enabled
        if ( get_option( 'NEXURA_show_last_login', '1' ) === '1' ) {
            add_filter( 'manage_users_columns', [ $this, 'add_last_login_column' ] );
            add_filter( 'manage_users_custom_column', [ $this, 'populate_last_login_column' ], 10, 3 );
        }
    }

    /**
     * Ensures the database schema is up to date (specifically for reCAPTCHA logs).
     */
    public function update_db_schema() {
        // WordPress does not run the activation hook when a plugin is UPDATED, so new
        // tables/columns and protected folders are applied here once per version.
        // Activator::activate() is safe to re-run (dbDelta + "create if missing" only).
        $current = defined( 'NEXURA_VERSION' ) ? NEXURA_VERSION : '0';
        if ( get_option( 'NEXURA_recaptcha_db_version' ) !== '1.0' || get_option( 'NEXURA_installed_version' ) !== $current ) {
            \Nexura_Security\Activator::activate();
            self::upgrade_existing_site( (string) get_option( 'NEXURA_installed_version', '' ) );
            update_option( 'NEXURA_recaptcha_db_version', '1.0' );
            update_option( 'NEXURA_installed_version', $current, true );
        }
    }

    /**
     * One-time steps for sites that used an older version. New installations are left alone.
     *
     * @param string $from Version that was installed before; empty when unknown.
     */
    private static function upgrade_existing_site( $from ) {
        $was_scanned = (int) get_option( 'NEXURA_last_completed_scan_time', 0 ) > 0;
        $installed   = (int) get_option( 'NEXURA_installed_on', 0 );
        $is_old_site = '' !== $from || $was_scanned || ( $installed > 0 && time() - $installed > DAY_IN_SECONDS );
        if ( ! $is_old_site || ( '' !== $from && version_compare( $from, '1.0.27', '>=' ) ) ) {
            return;
        }

        // Owners who already know the plugin do not need the guide for beginners.
        if ( $was_scanned ) {
            update_option( Setup_Guide::DONE, 1, false );

            // Before 1.0.27, updates and Smart Scan could remove known threats from the list.
            // One full scan in the background brings back whatever is still on the site.
            update_option( 'NEXURA_last_full_scan_time', 0, false );
            if ( ! wp_next_scheduled( 'NEXURA_rescan_after_update' ) ) {
                wp_schedule_single_event( time() + 5 * MINUTE_IN_SECONDS, 'NEXURA_rescan_after_update' );
            }
        }

        // The old baseline still lists every plugin update since it was made as a change.
        $fim = new File_Integrity();
        if ( $fim->has_baseline() ) {
            update_option( File_Integrity::REBUILD, 1, false );
        }
    }

    /**
     * Cleans up reCAPTCHA logs older than 30 days.
     */
    public function cleanup_recaptcha_logs() {
        $last_cleanup = get_option( 'NEXURA_recaptcha_last_cleanup', 0 );
        if ( time() - $last_cleanup > DAY_IN_SECONDS ) {
            global $wpdb;
            $table = $wpdb->prefix . 'NEXURA_recaptcha_logs';
            $wpdb->query( $wpdb->prepare( "DELETE FROM {$wpdb->prefix}NEXURA_recaptcha_logs WHERE timestamp < %s", gmdate( 'Y-m-d H:i:s', strtotime( '-30 days' ) ) ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery, WordPress.DB.PreparedSQL.InterpolatedNotPrepared
            update_option( 'NEXURA_recaptcha_last_cleanup', time() );
        }
    }

    /**
     * Records the user's last login time.
     */
    public function record_last_login( $user_login, $user ) {
        update_user_meta( $user->ID, 'NEXURA_last_login', time() );
    }

    /**
     * Adds the Last Login column to the Users list.
     */
    public function add_last_login_column( $columns ) {
        $columns['nexura_last_login'] = __( 'Last Login', 'nexura-security' );
        return $columns;
    }

    /**
     * Populates the Last Login column.
     */
    public function populate_last_login_column( $value, $column_name, $user_id ) {
        if ( 'nexura_last_login' === $column_name ) {
            $last_login = get_user_meta( $user_id, 'NEXURA_last_login', true );
            if ( ! empty( $last_login ) ) {
                return date_i18n( get_option( 'date_format' ) . ' ' . get_option( 'time_format' ), $last_login );
            }
            return __( 'Never', 'nexura-security' );
        }
        return $value;
    }

    /**
     * Hooked on wp_login to check if the user is required to have 2FA.
     */
    public function enforce_2fa_policy( $user_login, $user ) {
        // A passkey login is already two-factor.
        if ( Passkeys::is_passkey_login() ) {
            return;
        }
        // Enforcing 2FA is a Pro feature
        if ( function_exists( 'nexura_is_pro' ) && nexura_is_pro() ) {
            // Skip if IP is allowlisted
                if ( $this->is_ip_allowlisted() ) {
                    return;
                }

                // Get roles settings
                $roles_settings = get_option( 'NEXURA_2fa_roles', [] );
                $is_required = false;
                $is_disabled = false;

                foreach ( $user->roles as $role ) {
                    $setting = isset( $roles_settings[ $role ] ) ? $roles_settings[ $role ] : 'optional';
                    if ( $setting === 'required' ) {
                        $is_required = true;
                    } elseif ( $setting === 'disabled' ) {
                        $is_disabled = true;
                    }
                }

                $is_enabled = get_user_meta( $user->ID, 'NEXURA_2fa_enabled', true );

                if ( $is_disabled ) {
                    // If disabled by policy but they have it enabled, turn it off.
                    if ( $is_enabled === '1' ) {
                        update_user_meta( $user->ID, 'NEXURA_2fa_enabled', '0' );
                    }
                    return;
                }

                if ( $is_required && $is_enabled !== '1' ) {
                    // Check grace period
                    $grace_period_days = (int) get_option( 'NEXURA_2fa_grace_period', '10' );
                    $grace_start = get_user_meta( $user->ID, 'NEXURA_2fa_grace_period_start', true );
                    
                    if ( empty( $grace_start ) ) {
                        $grace_start = time();
                        update_user_meta( $user->ID, 'NEXURA_2fa_grace_period_start', $grace_start );
                    }

                    $days_passed = floor( ( time() - $grace_start ) / DAY_IN_SECONDS );
                    
                    if ( $days_passed > $grace_period_days ) {
                        // Grace period expired. Redirect user directly to 2FA setup screen.
                        // Avoid logging out before redirecting to admin_url(), which would trigger auth_redirect() loop.
                        $current_page = isset( $_GET['page'] ) ? sanitize_key( wp_unslash( $_GET['page'] ) ) : ''; // phpcs:ignore WordPress.Security.NonceVerification.Recommended
                        if ( $current_page !== 'nexura-login-security' ) {
                            wp_safe_redirect( admin_url( 'admin.php?page=nexura-login-security&tab=2fa&notice=forced' ) );
                            exit;
                        }
                    }
                }
            }
        }


    /**
     * Checks if a forced setup token is present and acts accordingly.
     */
    public function check_grace_period_enforcement() {
        if ( isset( $_GET['force_setup'] ) && ! is_user_logged_in() ) { // phpcs:ignore WordPress.Security.NonceVerification.Recommended
            $token = sanitize_text_field( wp_unslash( $_GET['force_setup'] ) ); // phpcs:ignore WordPress.Security.NonceVerification.Recommended
            $user_id = get_transient( 'NEXURA_2fa_force_setup_' . $token );
            if ( $user_id ) {
                $user = get_userdata( $user_id );
                delete_transient( 'NEXURA_2fa_force_setup_' . $token );
                if ( $user ) {
                    wp_set_current_user( $user->ID, $user->user_login );
                    wp_set_auth_cookie( $user->ID, true );
                    wp_safe_redirect( admin_url( 'admin.php?page=nexura-login-security&tab=2fa&notice=forced' ) );
                    exit;
                }
            }
        }
    }

    /**
     * Checks if the current IP is allowlisted.
     */
    private function is_ip_allowlisted() {
        $allowlist = get_option( 'NEXURA_ip_allowlist', '' );
        if ( empty( $allowlist ) ) {
            return false;
        }

        $ips = explode( "\n", $allowlist );
        $client_ip = class_exists( '\Nexura_Security\Attack_Logger' )
            ? \Nexura_Security\Attack_Logger::get_client_ip()
            : ( isset( $_SERVER['REMOTE_ADDR'] ) ? sanitize_text_field( wp_unslash( $_SERVER['REMOTE_ADDR'] ) ) : '' );

        foreach ( $ips as $ip ) {
            $ip = trim( $ip );
            if ( empty( $ip ) ) continue;

            if ( $ip === $client_ip ) {
                return true;
            }
            
            if ( strpos( $ip, '*' ) !== false ) {
                $pattern = str_replace( '\*', '.*', preg_quote( $ip, '/' ) );
                if ( preg_match( '/^' . $pattern . '$/', $client_ip ) ) {
                    return true;
                }
            }
        }

        return false;
    }
}
