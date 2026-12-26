<?php
namespace Nexura_Security;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Class Ghost_Admin_Protection
 * 
 * Detects and mitigates unauthorized administrator accounts created via SQLi or zero-day exploits.
 */
class Ghost_Admin_Protection {

    public function __construct() {
        // Run once daily via a transient check on admin_init, or directly hook to an existing cron
        add_action( 'admin_init', [ $this, 'daily_ghost_admin_scan' ] );
        
        // Also detect immediately if user is registered via normal WP functions
        add_action( 'user_register', [ $this, 'check_new_user_role' ], 10, 1 );
        add_action( 'profile_update', [ $this, 'check_new_user_role' ], 10, 2 );
        // "Change role to" on the Users page fires only this one
        add_action( 'set_user_role', [ $this, 'remember_promoted_admin' ], 10, 2 );
    }

    /**
     * An administrator or WP-CLI made this user an administrator: keep it.
     */
    public function remember_promoted_admin( $user_id, $role ) {
        if ( 'administrator' === $role && ( 'cli' === php_sapi_name() || current_user_can( 'promote_users' ) ) ) {
            $this->remember_admin( $user_id );
        }
    }

    private function remember_admin( $user_id ) {
        $known = array_filter( array_map( 'intval', (array) get_option( 'nexura_known_safe_admins', [] ) ) );
        // An empty list means the first scan has not run yet; it adds all current administrators.
        if ( $known && ! in_array( (int) $user_id, $known, true ) ) {
            $known[] = (int) $user_id;
            update_option( 'nexura_known_safe_admins', $known );
        }
    }

    /**
     * Checks if a newly registered or updated user is granted admin privileges illegally.
     */
    public function check_new_user_role( $user_id, $old_user_data = null ) {
        if ( ! get_option( 'NEXURA_enable_ghost_admin_protection', '1' ) ) {
            return;
        }

        $user = get_userdata( $user_id );
        if ( ! $user || ! in_array( 'administrator', (array) $user->roles, true ) ) {
            return; // Not an admin
        }

        // If the current user doing the action is NOT an admin themselves (or CLI), it's highly suspicious
        if ( ! is_user_logged_in() || ! current_user_can( 'create_users' ) ) {
            if ( php_sapi_name() !== 'cli' ) {
                // Rogue admin created! Demote immediately.
                $user->set_role( 'subscriber' );
                
                if ( class_exists( '\Nexura_Security\Attack_Logger' ) ) {
                    \Nexura_Security\Attack_Logger::log_attack( 'Localhost/DB', 'Ghost Admin Blocked (' . $user->user_login . ')', 'Demoted to Subscriber' );
                }
                // Send instant security alert
                Alert_System::send_alert(
                    'Ghost Admin Detected & Blocked',
                    sprintf( 'A rogue administrator account "%s" (ID: %d) was detected and automatically demoted to Subscriber. This may indicate a SQL injection or zero-day exploit attempt.', $user->user_login, $user_id ),
                    'critical'
                );
            } else {
                $this->remember_admin( $user_id );
            }
        } else {
            // An actual admin created this user, so it's safe. Add to whitelist.
            $known_admins = array_map( 'intval', (array) get_option( 'nexura_known_safe_admins', [] ) );
            $int_user_id  = (int) $user_id;
            if ( ! in_array( $int_user_id, $known_admins, true ) ) {
                $known_admins[] = $int_user_id;
                update_option( 'nexura_known_safe_admins', $known_admins );
            }
        }
    }

    /**
     * Scans for admins created directly via SQL injection (bypassing WP hooks).
     * Runs every 12 hours.
     */
    public function daily_ghost_admin_scan() {
        if ( ! get_option( 'NEXURA_enable_ghost_admin_protection', '1' ) ) {
            return;
        }

        if ( get_transient( 'nexura_ghost_admin_last_scan' ) ) {
            return; // Already scanned recently
        }
        set_transient( 'nexura_ghost_admin_last_scan', time(), 12 * HOUR_IN_SECONDS );

        $known_admins = array_map( 'intval', (array) get_option( 'nexura_known_safe_admins', [] ) );
        
        $current_admins = array_map( 'intval', (array) get_users( [ 'role' => 'administrator', 'fields' => 'ID' ] ) );
        
        if ( empty( $known_admins ) ) {
            // First time setup: whitelist all current admins assuming the site is clean right now
            update_option( 'nexura_known_safe_admins', $current_admins );
            return;
        }

        // None of the known administrators is left: the site was moved or restored from another copy,
        // where users have other IDs. Demoting everybody would lock the owner out, so start again.
        if ( ! array_intersect( $known_admins, $current_admins ) ) {
            update_option( 'nexura_known_safe_admins', $current_admins );
            Alert_System::send_alert(
                'Administrator list was renewed',
                'None of the administrators known to Nexura Security exists any more. This is normal after moving or restoring a site. Please check under Users that you know every administrator.',
                'high'
            );
            return;
        }

        foreach ( $current_admins as $admin_id ) {
            if ( ! in_array( (int) $admin_id, $known_admins, true ) ) {
                // A new admin appeared that we didn't whitelist!
                $user = get_userdata( $admin_id );
                if ( $user ) {
                    $user->set_role( 'subscriber' ); // Demote for safety
                    if ( class_exists( '\Nexura_Security\Attack_Logger' ) ) {
                        \Nexura_Security\Attack_Logger::log_attack( 'Database', 'Ghost Admin DB Scan (' . $user->user_login . ')', 'Demoted to Subscriber' );
                    }
                    // Send instant security alert
                    Alert_System::send_alert(
                        'Ghost Admin Detected in Database Scan',
                        sprintf( 'An unknown administrator account "%s" (ID: %d) was found during the scheduled ghost admin scan and has been demoted to Subscriber.', $user->user_login, $admin_id ),
                        'critical'
                    );
                }
            }
        }
    }
}
