<?php
namespace Nexura_Security;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Class Hardening
 * 
 * Applies security tweaks (disabling editors, headers, etc.).
 */
class Hardening {

    /**
     * Safely updates .htaccess and rolls back if it causes a 500 error.
     */
    public static function safe_htaccess_update( $file, $marker, $rules ) {
        require_once ABSPATH . 'wp-admin/includes/misc.php';
        
        $original_content = file_exists( $file ) ? @file_get_contents( $file ) : '';
        
        $result = insert_with_markers( $file, $marker, $rules );
        
        if ( $result ) {
            // Test if site is still accessible
            $test_url = home_url();
            $response = wp_remote_get( $test_url, [
                'timeout'   => 5,
                'sslverify' => false,
            ] );
            
            // If response is HTTP 500+ (meaning actual server crash)
            if ( ! is_wp_error( $response ) && wp_remote_retrieve_response_code( $response ) >= 500 ) {
                // Rollback
                if ( $original_content !== false && $original_content !== '' ) {
                    @file_put_contents( $file, $original_content );
                } else {
                    // File didn't exist or was empty
                    @file_put_contents( $file, '' );
                }
                return false;
            }
        }
        return $result;
    }

    /**
     * Applies enabled security hardening rules.
     */
    public function apply_rules() {
        // Disable file editor (Available in Free)
        if ( $this->is_rule_enabled( 'NEXURA_disable_file_editor' ) ) {
            if ( ! defined( 'DISALLOW_FILE_EDIT' ) ) {
                define( 'DISALLOW_FILE_EDIT', true ); // phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedConstantFound
            }
            add_filter( 'map_meta_cap', [ $this, 'NEXURA_disable_file_editor_caps' ], 10, 2 );
        }



        // API Hardening (Now handled by REST_Security_Free class)
    }


    /**
     * Disables the file editor capabilities.
     */
    public function NEXURA_disable_file_editor_caps( $caps, $cap ) {
        if ( in_array( $cap, [ 'edit_themes', 'edit_plugins', 'edit_files' ] ) ) {
            $caps = [ 'do_not_allow' ];
        }
        return $caps;
    }

    /**
     * Checks if a specific hardening rule is enabled in settings.
     *
     * @param string $rule_key The key for the hardening rule.
     * @return bool
     */
    private function is_rule_enabled( $rule_key ) {
        $val = get_option( $rule_key, false );
        if ( $val === 'disabled' ) {
            return false;
        }
        return (bool) $val;
    }


    /**
     * Initializes hooks for .htaccess rules rebuilding.
     */
    public function init_hooks() {
        $options = [
            'NEXURA_htaccess_wpconfig',
            'NEXURA_htaccess_indexes',
            'NEXURA_htaccess_file',
            'NEXURA_htaccess_xmlrpc',
            'NEXURA_htaccess_signature',
            'NEXURA_htaccess_author',
            'NEXURA_force_ssl',
            'NEXURA_enable_waf'
        ];

        foreach ( $options as $opt ) {
            add_action( "update_option_{$opt}", [ $this, 'rebuild_htaccess_rules' ], 10, 0 );
            add_action( "add_option_{$opt}", [ $this, 'rebuild_htaccess_rules' ], 10, 0 );
            add_action( "delete_option_{$opt}", [ $this, 'rebuild_htaccess_rules' ], 10, 0 );
        }

        add_action( "update_option_block_php_uploads", [ $this, 'toggle_uploads_protection' ], 10, 0 );
        add_action( "add_option_block_php_uploads", [ $this, 'toggle_uploads_protection' ], 10, 0 );
        add_action( "delete_option_block_php_uploads", [ $this, 'toggle_uploads_protection' ], 10, 0 );
    }

    /**
     * Toggles the uploads directory .htaccess protection.
     */
    public function toggle_uploads_protection() {
        if ( $this->is_rule_enabled( 'block_php_uploads' ) ) {
            $this->protect_uploads_directory();
        } else {
            $this->unprotect_uploads_directory();
        }
    }

    private function protect_uploads_directory() {
        $upload_dir = wp_upload_dir();
        $htaccess_file = $upload_dir['basedir'] . '/.htaccess';
        
        $rules = [
            '<IfModule mod_autoindex.c>',
            'Options -Indexes',
            '</IfModule>',
            '<Files *.php>',
            '<IfModule mod_authz_core.c>',
            'Require all denied',
            '</IfModule>',
            '<IfModule !mod_authz_core.c>',
            'Order allow,deny',
            'Deny from all',
            '</IfModule>',
            '</Files>'
        ];
        
        require_once ABSPATH . 'wp-admin/includes/misc.php';
        self::safe_htaccess_update( $htaccess_file, 'Nexura Security Uploads', $rules );
    }

    private function unprotect_uploads_directory() {
        $upload_dir = wp_upload_dir();
        $htaccess_file = $upload_dir['basedir'] . '/.htaccess';
        
        require_once ABSPATH . 'wp-admin/includes/misc.php';
        self::safe_htaccess_update( $htaccess_file, 'Nexura Security Uploads', [] );
    }

    /**
     * Builds the Force SSL rules: other hosts are refused, and http:// or the other
     * www form of the domain is redirected to the address set in WordPress.
     *
     * @param string $home_url     Address of the site.
     * @param string $site_url     Address of the WordPress files.
     * @param bool   $is_multisite True when several sites share this .htaccess.
     * @return string[] Lines for .htaccess, empty when the address cannot be used.
     */
    public static function force_ssl_rules( $home_url, $site_url, $is_multisite = false ) {
        $host = strtolower( (string) wp_parse_url( $home_url, PHP_URL_HOST ) );

        // A host with other characters cannot be compared with the Host header.
        if ( ! preg_match( '/^(?:[a-z0-9._-]+|\[[0-9a-f:.]+\])$/', $host ) ) {
            return [];
        }

        // The port belongs to the https:// address only when the site address is https:// itself.
        $port     = (int) wp_parse_url( $home_url, PHP_URL_PORT );
        $is_https = 'https' === strtolower( (string) wp_parse_url( $home_url, PHP_URL_SCHEME ) );
        $target   = 'https://' . $host . ( $is_https && $port && 443 !== $port ? ':' . $port : '' );

        $bare_host  = 0 === strpos( $host, 'www.' ) ? substr( $host, 4 ) : $host;
        $other_host = $host === $bare_host ? 'www.' . $bare_host : $bare_host;
        $any_port   = '(?::[0-9]+)?$ [NC]';
        $rules      = [];

        // Each rule gets its own block, so that [F] and [L] never skip the next one.
        if ( $is_multisite ) {
            // The sites of a network can have different domains. WordPress itself refuses unknown ones.
            $target = 'https://%{HTTP_HOST}';
        } else {
            // Refuse other Host headers. Both www forms are allowed, whichever one is the site address.
            $rules[] = '<IfModule mod_rewrite.c>';
            $rules[] = 'RewriteEngine On';
            $rules[] = 'RewriteCond %{HTTP_HOST} !^(?:www\.)?' . preg_quote( $bare_host ) . $any_port;
            $rules[] = 'RewriteRule .* - [F,L]';
            $rules[] = '</IfModule>';
        }

        // http:// to https://. Behind Cloudflare or another proxy %{HTTPS} can be off although the
        // visitor uses https://; redirecting then would never end.
        $rules[] = '<IfModule mod_rewrite.c>';
        $rules[] = 'RewriteEngine On';
        $rules[] = 'RewriteCond %{HTTPS} off';
        $rules[] = 'RewriteCond %{HTTP:X-Forwarded-Proto} !^https [NC]';
        $rules[] = 'RewriteCond %{HTTP:X-Forwarded-SSL} !^on$ [NC]';
        $rules[] = 'RewriteCond %{HTTP:CloudFront-Forwarded-Proto} !^https [NC]';
        $rules[] = 'RewriteCond %{HTTP:CF-Visitor} !https [NC]';
        $rules[] = 'RewriteRule ^ ' . $target . '%{REQUEST_URI} [L,R=301]';
        $rules[] = '</IfModule>';

        // The other www form to the site address. Not when WordPress itself runs on that other form
        // (login would break), nor when a proxy only changed the host on its way to this server.
        $site_host = strtolower( (string) wp_parse_url( $site_url, PHP_URL_HOST ) );
        if ( ! $is_multisite && $site_host === $host ) {
            $rules[] = '<IfModule mod_rewrite.c>';
            $rules[] = 'RewriteEngine On';
            $rules[] = 'RewriteCond %{HTTP_HOST} ^' . preg_quote( $other_host ) . $any_port;
            $rules[] = 'RewriteCond %{HTTP:X-Forwarded-Host} !^' . preg_quote( $host ) . ' [NC]';
            $rules[] = 'RewriteRule ^ ' . $target . '%{REQUEST_URI} [L,R=301]';
            $rules[] = '</IfModule>';
        }

        return $rules;
    }

    /**
     * Replaces the Force SSL rules that earlier versions wrote. They answered 403 on the
     * domain without www when the site address has www. Runs once after the update; everything
     * else in .htaccess stays as it is.
     */
    public function upgrade_force_ssl_rules() {
        // get_home_path() is only right inside wp-admin and wp-cron.php.
        $script = isset( $_SERVER['SCRIPT_FILENAME'] ) ? basename( sanitize_text_field( wp_unslash( $_SERVER['SCRIPT_FILENAME'] ) ) ) : '';
        if ( ! is_admin() && 'wp-cron.php' !== $script ) {
            return;
        }

        if ( 2 === (int) get_option( 'NEXURA_force_ssl_rules_version' ) || get_transient( 'NEXURA_force_ssl_upgrade_wait' ) ) {
            return;
        }

        if ( ! $this->is_rule_enabled( 'NEXURA_force_ssl' ) ) {
            update_option( 'NEXURA_force_ssl_rules_version', 2, true ); // Rules written later are new ones.
            return;
        }

        // Try again tomorrow if the file cannot be written now.
        set_transient( 'NEXURA_force_ssl_upgrade_wait', 1, DAY_IN_SECONDS );

        require_once ABSPATH . 'wp-admin/includes/file.php';
        $file = get_home_path() . '.htaccess';
        if ( ! file_exists( $file ) || self::replace_old_force_ssl_rules( $file ) ) {
            update_option( 'NEXURA_force_ssl_rules_version', 2, true );
            delete_transient( 'NEXURA_force_ssl_upgrade_wait' );
        }
    }

    /**
     * @param string $file Path of .htaccess.
     * @return bool True when no old rules are left in the file.
     */
    private static function replace_old_force_ssl_rules( $file ) {
        // phpcs:disable WordPress.PHP.NoSilencedErrors.Discouraged, WordPress.WP.AlternativeFunctions
        $content = @file_get_contents( $file );
        if ( false === $content ) {
            return false;
        }

        $old = '~<IfModule mod_rewrite\.c>\R'
            . 'RewriteEngine On\R'
            . 'RewriteCond %\{HTTP_HOST\} !\^\(www\\\\\.\)\?[^\s$]+\$ \[NC\]\R'
            . 'RewriteRule \.\* - \[F,L\]\R'
            . '</IfModule>\R'
            . '<IfModule mod_rewrite\.c>\R'
            . 'RewriteEngine On\R'
            . 'RewriteCond %\{HTTPS\} off\R'
            . 'RewriteRule \^\(\.\*\)\$ https://\S+%\{REQUEST_URI\} \[L,R=301\]\R'
            . '</IfModule>~';
        $rules = implode( "\n", self::force_ssl_rules( home_url(), site_url(), is_multisite() ) );
        $new   = preg_replace_callback( $old, function () use ( $rules ) {
            return $rules;
        }, $content );
        if ( null === $new ) {
            return false;
        }
        if ( $new === $content ) {
            return true;
        }

        // The file can be read-only (Server Lock); it gets its own permissions back below.
        clearstatcache( true, $file );
        $mode = @fileperms( $file );
        @chmod( $file, 0644 );
        $done = strlen( $new ) === @file_put_contents( $file, $new, LOCK_EX );
        if ( $done ) {
            $response = wp_remote_get( home_url(), [
                'timeout'   => 5,
                'sslverify' => false,
            ] );
            $done = is_wp_error( $response ) || wp_remote_retrieve_response_code( $response ) < 500;
        }
        if ( ! $done ) {
            @file_put_contents( $file, $content, LOCK_EX );
        }
        if ( $mode ) {
            @chmod( $file, $mode & 0777 );
        }
        // phpcs:enable
        return $done;
    }

    /**
     * Rebuilds the .htaccess file with active security rules.
     */
    public function rebuild_htaccess_rules() {
        if ( ! function_exists( 'get_home_path' ) ) {
            require_once ABSPATH . 'wp-admin/includes/file.php';
        }
        require_once ABSPATH . 'wp-admin/includes/misc.php';

        $htaccess_file = get_home_path() . '.htaccess';
        $rules = [];

        // 3. Protect .htaccess itself
        if ( $this->is_rule_enabled( 'NEXURA_htaccess_file' ) ) {
            $rules[] = '<Files .htaccess>';
            $rules[] = 'Require all denied';
            $rules[] = '</Files>';
        }

        // 4. Disable XML-RPC
        if ( $this->is_rule_enabled( 'NEXURA_htaccess_xmlrpc' ) ) {
            $rules[] = '<Files xmlrpc.php>';
            $rules[] = '<IfModule mod_authz_core.c>';
            $rules[] = 'Require all denied';
            $rules[] = '</IfModule>';
            $rules[] = '<IfModule !mod_authz_core.c>';
            $rules[] = 'Order allow,deny';
            $rules[] = 'Deny from all';
            $rules[] = '</IfModule>';
            $rules[] = '</Files>';
        }

        // 5. Disable Server Signature
        if ( $this->is_rule_enabled( 'NEXURA_htaccess_signature' ) ) {
            $rules[] = 'ServerSignature Off';
        }

        // 6. Block Author Scans
        if ( $this->is_rule_enabled( 'NEXURA_htaccess_author' ) ) {
            $rules[] = '<IfModule mod_rewrite.c>';
            $rules[] = 'RewriteEngine On';
            $rules[] = 'RewriteCond %{QUERY_STRING} (author=\d+) [NC]';
            $rules[] = 'RewriteRule .* - [F]';
            $rules[] = '</IfModule>';
        }

        // 7. Force SSL (HTTPS)
        if ( $this->is_rule_enabled( 'NEXURA_force_ssl' ) ) {
            $rules = array_merge( $rules, self::force_ssl_rules( home_url(), site_url(), is_multisite() ) );
        }

        // 8. WAF & Auto-Restore (auto_prepend_file)
        $actual_waf_path = NEXURA_PLUGIN_DIR . 'nexura-waf.php';
        $bootstrap_path  = get_home_path() . 'nexura-waf-bootstrap.php';
        $is_apache_mod   = ( strpos( php_sapi_name(), 'apache' ) !== false );
        
        if ( $this->is_rule_enabled( 'NEXURA_enable_waf' ) && file_exists( $actual_waf_path ) ) {
            // Write the fail-safe bootstrap file
            $bootstrap_content = "<?php\n// Nexura Security WAF Bootstrap\n// This file is generated automatically. Do not edit.\nif ( file_exists( '" . addslashes( $actual_waf_path ) . "' ) ) {\n    include_once '" . addslashes( $actual_waf_path ) . "';\n}\n";
            @file_put_contents( $bootstrap_path, $bootstrap_content );

            if ( $is_apache_mod ) {
                $rules[] = '<IfModule mod_php.c>';
                $rules[] = 'php_value auto_prepend_file "' . $bootstrap_path . '"';
                $rules[] = '</IfModule>';
                $rules[] = '<IfModule mod_php7.c>';
                $rules[] = 'php_value auto_prepend_file "' . $bootstrap_path . '"';
                $rules[] = '</IfModule>';
                $rules[] = '<IfModule mod_php8.c>';
                $rules[] = 'php_value auto_prepend_file "' . $bootstrap_path . '"';
                $rules[] = '</IfModule>';
            }
        }

        // Write to file using WordPress native function
        $rules = apply_filters( 'nexura_htaccess_rules', $rules );
        
        // Ensure .htaccess is writable before writing
        if ( file_exists( $htaccess_file ) ) {
            @chmod( $htaccess_file, 0644 ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_chmod
            
            // Clean up any legacy nexura-security-pro path in existing .htaccess
            $current_htaccess = @file_get_contents( $htaccess_file );
            if ( $current_htaccess && strpos( $current_htaccess, 'nexura-security-pro' ) !== false ) {
                $cleaned_htaccess = str_replace( 'nexura-security-pro', basename( NEXURA_PLUGIN_DIR ), $current_htaccess );
                @file_put_contents( $htaccess_file, $cleaned_htaccess );
            }
        }
        
        self::safe_htaccess_update( $htaccess_file, 'Nexura Security', $rules );
        
        // Write to .user.ini for CGI/FastCGI/Litespeed servers (cPanel, Nginx, etc.)
        $user_ini_file = get_home_path() . '.user.ini';
        $ini_marker_start = "; BEGIN Nexura Security\n";
        $ini_marker_end   = "; END Nexura Security\n";
        
        $current_ini = file_exists( $user_ini_file ) ? @file_get_contents( $user_ini_file ) : '';
        // Remove old Nexura block and legacy nexura-security-pro path
        $pattern = '/; BEGIN Nexura Security.*?; END Nexura Security\n?/s';
        $current_ini = preg_replace( $pattern, '', (string) $current_ini );
        if ( strpos( $current_ini, 'nexura-security-pro' ) !== false ) {
            $current_ini = str_replace( 'nexura-security-pro', basename( NEXURA_PLUGIN_DIR ), $current_ini );
        }
        
        if ( $this->is_rule_enabled( 'NEXURA_enable_waf' ) && file_exists( $bootstrap_path ) ) {
            $new_ini = $ini_marker_start . "auto_prepend_file = '{$bootstrap_path}'\n" . $ini_marker_end;
            $current_ini = trim( $current_ini ) . "\n\n" . $new_ini;
        }
        
        if ( ! empty( trim( $current_ini ) ) ) {
            @file_put_contents( $user_ini_file, trim( $current_ini ) . "\n" );
        } elseif ( file_exists( $user_ini_file ) ) {
            wp_delete_file( $user_ini_file );
        }

        if ( get_option( 'nexura_server_lock_applied' ) && file_exists( $htaccess_file ) ) {
            @chmod( $htaccess_file, 0444 ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_chmod
        }
    }
}
