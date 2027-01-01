<?php
/**
 * Nexura Security - Endpoint WAF (Production-Grade Architecture)
 * Runs via auto_prepend_file or plugin boot before WordPress core loads.
 * Features: Context-Aware Rule Engine, Tiered Memory Caching, DB Fallback.
 */

// phpcs:ignoreFile missing_direct_file_access_protection, PluginCheck.Files.DirectAccess, WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedConstantFound

// If running via auto_prepend_file or bootstrap before WordPress core loads, define ABSPATH safely.
if ( ! defined( 'ABSPATH' ) && basename( __FILE__ ) !== basename( $_SERVER['SCRIPT_FILENAME'] ?? '' ) ) {
    $nexura_root = dirname( dirname( dirname( __DIR__ ) ) ) . DIRECTORY_SEPARATOR;
    if ( file_exists( $nexura_root . 'wp-config.php' ) || file_exists( dirname( $nexura_root ) . DIRECTORY_SEPARATOR . 'wp-config.php' ) ) {
        define( 'ABSPATH', $nexura_root );
    }
}

if ( ! defined( 'ABSPATH' ) ) {
    exit;
}

if ( ! defined( 'NEXURA_WAF_LOG_DIR' ) ) {
    // Pure PHP path detection — no WordPress API, safe before WP loads.
    // Walk up from: wp-content/plugins/nexura-security/nexura-waf.php
    //           to: wp-content/uploads/nexura-security
    $nexura_waf_uploads = dirname( dirname( dirname( __DIR__ ) ) ) . DIRECTORY_SEPARATOR
        . 'wp-content' . DIRECTORY_SEPARATOR . 'uploads' . DIRECTORY_SEPARATOR . 'nexura-security';
    define( 'NEXURA_WAF_LOG_DIR', $nexura_waf_uploads );
    unset( $nexura_waf_uploads );
}

class NEXURA_Endpoint_WAF {
    
    private $rate_limit_hits = 300;
    private $rate_limit_window = 60;
    private $settings = [];
    private $banned_ips_cache = null;

    public function run() {
        if ( php_sapi_name() === 'cli' ) return;
        
        $this->load_settings();

        $enable_waf = $this->settings['NEXURA_enable_waf'] ?? 'protecting';
        if ( in_array( $enable_waf, [ '1', 1, true ], true ) ) $enable_waf = 'protecting';
        if ( in_array( $enable_waf, [ '0', 0, false ], true ) ) $enable_waf = 'disabled';
        
        if ( $enable_waf === 'disabled' ) {
            return;
        }

        $ip = $this->get_ip();
        if ( ! $ip || in_array( $ip, [ '127.0.0.1', '::1', 'localhost' ], true ) ) return;

        // The mode is saved as NEXURA_enable_waf ('protecting' | 'learning'). The old code read a
        // 'waf_mode' key that is never saved, so Learning mode still blocked and banned visitors.
        $waf_mode = ( 'learning' === $enable_waf ) ? 'learning' : 'protecting';

        // 1. Memory / Fast Ban Check
        if ( $this->is_ip_banned( $ip ) ) {
            $this->fast_block( 'Permanently Banned (Repeat Offender)', $ip, 403, 0, $waf_mode );
        }
        if ( self::is_temp_blocked( $ip ) ) {
            $this->fast_block( 'Temporarily Blocked (Automated Attack)', $ip, 403, 0, $waf_mode );
        }

        // 2. Rate Limiting Check
        if ( $this->check_rate_limit( $ip ) ) {
            $this->fast_block( 'Rate Limit Exceeded', $ip, 429, 0, $waf_mode );
        }

        // 3. Geo-Blocking Check
        if ( $this->check_geo_block( $ip ) ) {
            $this->fast_block( 'Geo-Blocked (Country Not Allowed)', $ip, 403, 0, $waf_mode );
        }

        // 4. Custom Firewall Rules
        if ( $this->check_custom_rules( $ip ) ) {
            $this->fast_block( 'Blocked by Custom Firewall Rule', $ip, 403, 0, $waf_mode );
        }

        // 5. Context-Aware Payload Inspection Engine
        $this->inspect_payload_contextual( $ip );
    }

    /**
     * Load settings with Memory Cache fallback.
     */
    private function load_settings() {
        if ( function_exists( 'apcu_fetch' ) ) {
            $cached = apcu_fetch( 'nexura_waf_settings' );
            if ( is_array( $cached ) ) {
                $this->settings = $cached;
                return;
            }
        }

        $settings_file = NEXURA_WAF_LOG_DIR . '/waf_settings.json';
        if ( file_exists( $settings_file ) ) {
            $this->settings = json_decode( @file_get_contents( $settings_file ), true ) ?: [];
        }

        if ( function_exists( 'apcu_store' ) && ! empty( $this->settings ) ) {
            apcu_store( 'nexura_waf_settings', $this->settings, 120 );
        }
    }

    /**
     * Tiered IP Ban Check (APCu RAM -> Local JSON Cache).
     *
     * APCu cache is validated against the 30-day expiry on every check so that
     * an IP whose ban has expired in the JSON file is not kept banned indefinitely
     * by a stale APCu entry (which has a 1-hour TTL of its own).
     */
    private function is_ip_banned( $ip ) {
        if ( function_exists( 'apcu_fetch' ) ) {
            $banned_ram = apcu_fetch( 'nexura_banned_ips' );
            if ( is_array( $banned_ram ) && isset( $banned_ram[ $ip ] ) ) {
                // Validate expiry even for cached data to avoid stale bans.
                $thirty_days_ago = time() - 2592000;
                return $banned_ram[ $ip ] >= $thirty_days_ago;
            }
        }

        if ( $this->banned_ips_cache === null ) {
            $ban_file = NEXURA_WAF_LOG_DIR . '/banned_ips.json';
            $this->banned_ips_cache = file_exists( $ban_file ) ? ( json_decode( @file_get_contents( $ban_file ), true ) ?: [] ) : [];
        }

        if ( isset( $this->banned_ips_cache[ $ip ] ) ) {
            $thirty_days_ago = time() - 2592000;
            if ( $this->banned_ips_cache[ $ip ] >= $thirty_days_ago ) {
                return true;
            }
        }

        return false;
    }

    /**
     * Production-Grade Context-Aware Payload Inspection.
     */
    private function inspect_payload_contextual( $ip ) {
        $request_uri  = $_SERVER['REQUEST_URI'] ?? '';
        $query_string = $_SERVER['QUERY_STRING'] ?? '';
        $user_agent   = $_SERVER['HTTP_USER_AGENT'] ?? '';
        $method       = strtoupper( $_SERVER['REQUEST_METHOD'] ?? 'GET' );

        $lower_uri = strtolower( $request_uri );

        // Determine Endpoint Context
        $is_admin_post    = ( strpos( $lower_uri, 'wp-admin/post.php' ) !== false || strpos( $lower_uri, 'wp-admin/post-new.php' ) !== false );
        $is_gutenberg_api = ( strpos( $lower_uri, 'wp-json/wp/v2/posts' ) !== false || strpos( $lower_uri, 'wp-json/wp/v2/pages' ) !== false );
        $is_login         = ( strpos( $lower_uri, 'wp-login.php' ) !== false );
        $is_ajax          = ( strpos( $lower_uri, 'admin-ajax.php' ) !== false );
        $is_uploads       = ( strpos( $lower_uri, '/uploads/' ) !== false );
        $is_xmlrpc        = ( strpos( $lower_uri, 'xmlrpc.php' ) !== false );

        // Direct Execution Defense for Uploads directory
        $uri_path = (string) parse_url( $request_uri, PHP_URL_PATH );
        if ( $is_uploads && preg_match( '/\.(php\d?|phtml|phps|pht|phar|inc)$/i', $uri_path ) ) {
            $waf_mode = ( ( $this->settings['NEXURA_enable_waf'] ?? '' ) === 'learning' ) ? 'learning' : 'protecting';
            $this->fast_block( 'Direct PHP Execution in Uploads Directory', $ip, 403, 3, $waf_mode );
        }

        $risk_score = 0;
        $context_signals = [];

        if ( in_array( $method, ['POST', 'PUT', 'DELETE'], true ) ) {
            $risk_score += 2;
            $context_signals[] = 'State-changing Method';
        }

        if ( $is_login ) {
            $risk_score += 5;
            $context_signals[] = 'Login Endpoint';
        }

        // XML-RPC requests carry higher inherent risk: they tunnel method calls
        // inside XML bodies which bypass standard form-field inspection.
        if ( $is_xmlrpc ) {
            $risk_score += 10;
            $context_signals[] = 'XML-RPC Endpoint';
        }

        // Authenticated User Discount.
        // Only granted when WordPress has fully loaded and can verify the session.
        // We do NOT use the auth cookie here: an attacker can forge
        // 'wordpress_logged_in_*' to reduce their risk score by 25 points,
        // potentially evading detection thresholds (e.g. bringing score from
        // 80 → 55, skipping a hard block entirely).
        $is_logged_in = false;
        if ( function_exists( 'is_user_logged_in' ) && is_user_logged_in() ) {
            $is_logged_in = true;
        }

        if ( $is_logged_in ) {
            $risk_score -= 25;
            $context_signals[] = 'Authenticated User Context';
        }

        // Bad Bots Detection
        $enable_bots = $this->settings['NEXURA_enable_bot_protection'] ?? 1;
        if ( $enable_bots ) {
            $lower_ua = strtolower( $user_agent );
            // Only include bots that are unambiguously malicious or never used by
            // legitimate services. curl/wget/python-requests are intentionally
            // excluded because they are widely used by uptime monitors, CI/CD
            // pipelines, and API clients — blocking them causes false positives. Search engines and
            // SEO crawlers (Baidu, Petal, Ahrefs, Semrush ...) are not attackers; robots.txt is the
            // place to refuse those.
            $bad_bots = ['libwww-perl', 'nmap', 'sqlmap', 'zmeu',
                         'masscan', 'zgrab', 'nikto', 'dirbuster', 'nuclei'];
            foreach ( $bad_bots as $bot ) {
                if ( strpos( $lower_ua, $bot ) !== false ) {
                    $risk_score += 30;
                    $context_signals[] = 'Known Malicious Bot';
                    break;
                }
            }
        }

        // AI attack agents (ARTEX and its copies) and their web shells. Matched by the exact names the
        // tools send, never by the bare word, which is also an ordinary company and product name.
        $is_attack_tool = isset( $_SERVER['HTTP_X_ARTX_KEY'] );
        if ( ! $is_attack_tool && $enable_bots ) {
            $is_attack_tool = (bool) preg_match(
                '~\bartex-(?:pentest|readonly|audit|verify|worker|spawn|enrich|auth|i\d)|\bartexverify/|\bantifox-(?:enrich|selfupdate)|\(spa-api-recon\)|artex-authorized-pentest|^mozilla/5\.0 \(?artex\)?$~i',
                $user_agent
            );
        }

        // Gather payloads safely
        // Total inspection budget: 256 KB across ALL payloads combined.
        // This prevents memory exhaustion attacks via many large parameters.
        $inspection_budget = 262144; // 256 KB
        $budget_used       = 0;

        $payloads   = [];
        $header_str = $request_uri . $query_string . $user_agent;
        $payloads[] = substr( $header_str, 0, min( strlen( $header_str ), $inspection_budget ) );
        $budget_used += strlen( end( $payloads ) );

        if ( $budget_used < $inspection_budget ) {
            $raw_input = @file_get_contents( 'php://input' );
            if ( $raw_input ) {
                $allowed   = $inspection_budget - $budget_used;
                $chunk     = substr( $raw_input, 0, min( 32768, $allowed ) );
                $payloads[]  = $chunk;
                $budget_used += strlen( $chunk );
            }
        }

        // Add GET/POST/COOKIE parameters under remaining budget
        if ( $budget_used < $inspection_budget ) {
            $input_data = array_merge( $_GET, $_POST, $_COOKIE ); // phpcs:ignore WordPress.Security.NonceVerification
            array_walk_recursive( $input_data, function( $item ) use ( &$payloads, &$budget_used, $inspection_budget ) {
                if ( $budget_used >= $inspection_budget ) return;
                if ( is_string( $item ) && strlen( $item ) > 2 ) {
                    $allowed    = $inspection_budget - $budget_used;
                    $chunk      = substr( $item, 0, min( 16384, $allowed ) );
                    $payloads[] = $chunk;
                    $budget_used += strlen( $chunk );
                }
            });
        }

        // 🛡️ PRODUCTION-GRADE CONTEXTUAL ATTACK SIGNATURES (ZERO Standalone Word Matching)
        $signal_rules = [
            'Suspicious HTML Script Tag'  => ['score' => 25, 'pattern' => '/<script[^>]*>.*?<\/script>/is'],
            'Suspicious JS Protocol'    => ['score' => 30, 'pattern' => '/javascript\s*:\s*(?:alert|eval|prompt|document|window|location)/i'],
            'Event Handler Injection'    => ['score' => 25, 'pattern' => '/on(error|load|click|mouseover|submit)\s*=\s*[\'"]?[^\'">]*(?:alert|eval|prompt|document)/i'],
            'Suspicious JS Evaluation'  => ['score' => 25, 'pattern' => '/(?:ev' . 'al\s*\(|prompt\s*\(|alert\s*\()/i'],
            'Document Cookie Access'     => ['score' => 20, 'pattern' => '/(?:document\.cookie|window\.name|sessionStorage\.getItem)/i'],
            'External Script Payload'    => ['score' => 35, 'pattern' => '/<script[^>]+src\s*=\s*[\'"]?https?:\/\//i'],
            
            // Contextual SQLi Rules (NO standalone 'select', 'insert', 'update', 'delete')
            // UNION SELECT must be followed by SQL syntax (column list, NULL, *, FROM ...), so a
            // search such as "union select committee" is not blocked.
            'SQLi UNION SELECT'          => ['score' => 45, 'pattern' => '/\bunion\b[\s\/*()]+(?:all[\s\/*()]+|distinct[\s\/*()]+)?select\b[\s\/*()]+(?:\*|null\b|\d|@@|0x[0-9a-f]|concat|char\s*\(|group_concat|[\w`.]+\s*(?:,|\bfrom\b))/i'],
            // SQLi Boolean Tautology — tightened to require numeric/quoted literal
            // on BOTH sides of the = operator AND the classic '1'='1' / 1=1 pattern,
            // which dramatically cuts false-positives from legitimate content like
            // "status=active" or "role=admin" in API payloads.
            'SQLi Boolean Tautology' => ['score' => 40, 'pattern' => '/\b(or|and)\b\s+[\'"]?\d+[\'"]?\s*=\s*[\'"]?\d+[\'"]?/i'],
            // "select ... from" only counts when it looks like SQL (column list, *, functions or a
            // database table), never for plain sentences like "select one item from the list".
            'SQLi Functions & Schema'    => ['score' => 45, 'pattern' => '/(\bselect\b[\s\/*(]+(?:\*|@@\w+|null\b|count\s*\(|concat\s*\(|group_concat\s*\(|char\s*\(|0x[0-9a-f]+|[\w`]+(?:\s*,\s*[\w`.]+)+)[\s\S]{0,120}?\bfrom\b|\bselect\b[\s\S]{1,120}?\bfrom\s+`?(?:information_schema|mysql\.|\w*(?:users|usermeta|options)\b)|\bsleep\s*\(\s*\d+\s*\)|\bbenchmark\s*\(|\binformation_schema\b|\bextractvalue\s*\(|\bupdatexml\s*\(|\bwaitfor\s+delay\b|\bpg_sleep\s*\()/i'],
            // A quote followed by an SQL comment at the END of the value (admin'-- ). Text such as
            // "great product" -- and more ... is normal writing and is not matched.
            'SQLi Comment Injection'     => ['score' => 35, 'pattern' => '/(\/\*!\d*.*?\*\/|[\'"]\s*\)*\s*--[\s-]*$|;\s*--[\s-]*$)/i'],

            // 1; DROP TABLE x : only right after a short value, never inside an article about SQL.
            'SQLi Stacked Query'         => ['score' => 45, 'pattern' => '/^\s*[\'"]?[\w\-]{0,40}[\'"]?\s*\)*\s*;\s*(?:drop|truncate|alter)\s+table\s+(?:if\s+exists\s+)?`?\w+/i'],

            'Command Injection'          => ['score' => 45, 'pattern' => '/(?:\bexec\s+xp_cmdshell\b|;\s*wget\b|;\s*curl\b|;\s*system\s*\(|(?:\|\||&&|[;|`])\s*(?:cat\s+\/etc\/|wget\s+|curl\s+|nc\s+-|ncat\s|bash\s+-|sh\s+-c|\/bin\/(?:ba)?sh\b|chmod\s+[0-7]{3}|whoami\b|uname\s+-a|id\s*(?:;|$))|\$\(\s*(?:curl|wget|cat|id|whoami|bash|sh|nc)\b|`\s*(?:id|whoami|uname|cat\s|curl\s|wget\s))/i'],
            // Writing files through SQL, planting a trigger that brings malware back after cleaning,
            // or adding users and settings directly.
            'SQLi Persistence'           => ['score' => 50, 'pattern' => '/\binto\s+(?:out|dump)file\s*[\'"]|\bload_file\s*\(\s*(?:[\'"]|0x)|\bcreate\s+(?:definer\s*=\s*\S+\s+)?trigger\b[\s\S]{1,120}?\b(?:before|after)\s+(?:insert|update|delete)\s+on\b|\bset\s+global\s+general_log|\binsert\s+into\s+`?\w*(?:users|usermeta|options)`?\s*\([^)]{3,200}\)\s*(?:values|select)\b/i'],
            'AI Attack Tool Marker'      => ['score' => 40, 'pattern' => '/\b(?:ARTEX_WRITE_PROBE|ARTX_PERSIST_OK|artex_control_marker_\w+|ARTEX-PROBE-\d{4})\b/i'],
            'PHP Code Execution Payload' => ['score' => 50, 'pattern' => '/(?:eval\s*\(\s*base64_decode|gzinflate\s*\(\s*base64_decode|passthru\s*\(|shell_exec\s*\()/i'],
            'Path Traversal Probe'       => ['score' => 35, 'pattern' => '/(?:\.\.\/|\.\.\\\|\%2e\%2e\%2f|etc\/passwd|win\.ini|wp-config\.php)/i'],
            'Known Vulnerability Exploit' => ['score' => 50, 'pattern' => '/(?:<!ENTITY\s+|SYSTEM\s+[\'"]file:|wp2shell|wp-includes\/wp-vcd|class-wp-vcd|auto-created-admin)/i'],
            'Remote File Inclusion'      => ['score' => 45, 'pattern' => '/(?:https?|ftp):\/\/[^\/]+\/(?:shell|c' . '99|r' . '57|cmd|backdoor|ws|payload)/i'],
            'Hex/Base64 Obfuscation'     => ['score' => 20, 'pattern' => '/(?:\\\\x[0-9a-fA-F]{2}){4,}/'],
            'Log4Shell / JNDI Injection' => ['score' => 50, 'pattern' => '/\$\{(?:jndi|\$\{(?:lower|upper|env|sys)|env:|sys:)[^}]{0,200}/i'],
            'PHP Stream Wrapper Abuse'   => ['score' => 50, 'pattern' => '/(?:php|phar|expect|zip|glob):\/\/(?:filter|input|stdin|memory|temp|[\w\/.-]{2,})/i'],
            'PHP Object Injection'       => ['score' => 40, 'pattern' => '/(?:^|[;{\s"])O:\d+:"[A-Za-z_\\\\][\w\\\\]*":\d+:\{/'],
        ];

        $triggered_signals = [];
        if ( $is_attack_tool ) {
            $triggered_signals['AI Attack Tool'] = 50;
            $risk_score += 50;
        }

        // Admin Content Exemption Context (Gutenberg / Post editing for verified admins).
        //
        // SECURITY: We do NOT fall back to cookie inspection when WordPress has not
        // loaded yet. An attacker can forge any cookie header (the cookie is never
        // cryptographically validated here), so granting WAF exemptions based on an
        // unverified cookie would allow bypassing XSS/SQLi inspection entirely.
        //
        // If WordPress has loaded, we verify via is_user_logged_in() + capability
        // check. Otherwise we apply the full rule-set — a safe default.
        $is_wp_admin_context = false;
        if ( $is_admin_post || $is_gutenberg_api ) {
            if (
                function_exists( 'is_user_logged_in' ) && is_user_logged_in()
                && function_exists( 'current_user_can' ) && current_user_can( 'edit_posts' )
            ) {
                $is_wp_admin_context = true;
            }
            // No cookie fallback — forged cookies would bypass WAF inspection.
        }

        if ( $is_wp_admin_context ) {
            // Only inspect high confidence shell/RFI/PHP execution signatures
            $critical_rules = [
                'PHP Code Execution Payload'  => $signal_rules['PHP Code Execution Payload'],
                'Known Vulnerability Exploit' => $signal_rules['Known Vulnerability Exploit'],
                'Remote File Inclusion'       => $signal_rules['Remote File Inclusion'],
                'Command Injection'           => $signal_rules['Command Injection'],
                'Log4Shell / JNDI Injection'  => $signal_rules['Log4Shell / JNDI Injection'],
                'PHP Stream Wrapper Abuse'    => $signal_rules['PHP Stream Wrapper Abuse'],
            ];
            $signal_rules = $critical_rules;
        }

        foreach ( $payloads as $payload ) {
            if ( empty( $payload ) ) continue;

            $inspect_string = substr( $payload, 0, 16384 );
            // Primary decode: URL-encoded payloads (standard form submissions, GET params).
            $decoded = urldecode( $inspect_string );

            // Secondary decode: HTML/XML entity-encoded payloads.
            // XML-RPC and some XSS vectors hide attack strings inside HTML entities
            // e.g. &#x65;&#x76;&#x61;&#x6c; => eval. urldecode() misses these.
            $decoded = html_entity_decode( $decoded, ENT_QUOTES | ENT_HTML5, 'UTF-8' );

            foreach ( $signal_rules as $signal_name => $rule ) {
                if ( ! isset( $triggered_signals[ $signal_name ] ) && preg_match( $rule['pattern'], $decoded ) ) {
                    $triggered_signals[ $signal_name ] = $rule['score'];
                    $risk_score += $rule['score'];
                }
            }
        }

        // ── Score Floor Rules ─────────────────────────────────────────────────
        // Any single unambiguous attack signal must reach at minimum a SOFT BLOCK
        // (tier 60) regardless of context discounts (e.g. low base score).
        // This prevents a negative context discount from absorbing the penalty.

        // Tier 80 floor: critically dangerous, always hard-block.
        $critical_signals = [
            'Known Vulnerability Exploit', 'PHP Code Execution Payload',
            'Remote File Inclusion',       'Command Injection',
            'SQLi UNION SELECT',           'Log4Shell / JNDI Injection',
            'PHP Stream Wrapper Abuse',    'SQLi Persistence',
            'AI Attack Tool',
        ];
        foreach ( $critical_signals as $sig ) {
            if ( isset( $triggered_signals[ $sig ] ) ) {
                if ( $risk_score < 80 ) $risk_score = 80;
                break;
            }
        }

        // Tier 60 floor: serious single signals — soft-block at minimum.
        $serious_signals = [
            'Suspicious HTML Script Tag',   'Event Handler Injection',
            'External Script Payload',      'Suspicious JS Protocol',
            'SQLi Boolean Tautology',       'SQLi Functions & Schema',
            'SQLi Comment Injection',       'Path Traversal Probe',
            'Hex/Base64 Obfuscation',       'PHP Object Injection',
            'AI Attack Tool Marker',        'SQLi Stacked Query',
        ];
        foreach ( $serious_signals as $sig ) {
            if ( isset( $triggered_signals[ $sig ] ) ) {
                if ( $risk_score < 60 ) $risk_score = 60;
                break;
            }
        }

        // Tier 60 floor for scanner/attack bots.
        if ( in_array( 'Known Malicious Bot', $context_signals, true ) ) {
            if ( $risk_score < 60 ) $risk_score = 60;
        }

        $risk_score = max( 0, $risk_score );


        // Action Tiers
        if ( $risk_score >= 100 ) {
            $this->handle_risk_action( 100, $triggered_signals, $context_signals, $ip, $risk_score );
        } elseif ( $risk_score >= 80 ) {
            $this->handle_risk_action( 80, $triggered_signals, $context_signals, $ip, $risk_score );
        } elseif ( $risk_score >= 60 ) {
            $this->handle_risk_action( 60, $triggered_signals, $context_signals, $ip, $risk_score );
        } elseif ( $risk_score >= 30 ) {
            $this->handle_risk_action( 30, $triggered_signals, $context_signals, $ip, $risk_score );
        }
    }

    private function handle_risk_action( $tier, $signals, $context, $ip, $score ) {
        $signal_names = implode( ', ', array_merge( array_keys( $signals ), $context ) );
        $reason = "Risk Tier $tier (Score: $score) | Signals: $signal_names";
        
        $waf_mode = $this->settings['NEXURA_enable_waf'] ?? 'protecting';
        if ( in_array( $waf_mode, [ '1', 1, true ], true ) ) $waf_mode = 'protecting';
        if ( in_array( $waf_mode, [ '0', 0, false ], true ) ) $waf_mode = 'disabled';
        
        if ( $waf_mode === 'disabled' ) {
            return;
        }

        // Tier 30-59: LOG ONLY (Do not block)
        if ( $tier === 30 ) {
            $this->log_attack( "Monitor: $reason", $ip );
            return;
        }

        // Tier 60-79: SOFT BLOCK
        if ( $tier === 60 ) {
            if ( $waf_mode === 'learning' ) {
                $this->log_attack( "[Learning] Soft Block bypass: $reason", $ip );
                return;
            }
            
            $this->log_attack( "Soft Block: $reason", $ip );
            $this->count_blocked_attempt( $ip );
            header( 'HTTP/1.1 403 Forbidden' );
            header( 'Status: 403 Forbidden' );
            header( 'Cache-Control: no-store, no-cache, must-revalidate' );
            header( 'X-Nexura-Action: soft-block' );
            
            $accept = $_SERVER['HTTP_ACCEPT'] ?? '';
            $content_type = $_SERVER['CONTENT_TYPE'] ?? '';
            if ( strpos( $accept, 'application/json' ) !== false || strpos( $content_type, 'application/json' ) !== false ) {
                header( 'Content-Type: application/json' );
                echo json_encode( ['error' => 'Suspicious activity detected.', 'code' => 'rest_forbidden', 'status' => 403] );
            } else {
                echo '<!DOCTYPE html><html><head><title>Access Denied</title></head>';
                echo '<body style="font-family:system-ui, sans-serif; text-align:center; padding: 50px; background:#0f172a; color:#fff;">';
                echo '<h1 style="color:#ef4444;">Access Denied</h1>';
                echo '<p>Your request has been soft-blocked due to suspicious activity.</p>';
                echo '<p style="font-size: 14px; color: #94a3b8;">Your IP: ' . htmlspecialchars( $ip ) . '</p>';
                echo '</body></html>';
            }
            exit;
        }

        // Tier 80-99: HARD BLOCK (1 Strike) | Tier 100+: HARD BLOCK + BAN (3 Strikes)
        $strikes = ( $tier >= 100 ) ? 3 : 1;
        $this->fast_block( $reason, $ip, 403, $strikes, $waf_mode );
    }

    private function fast_block( $reason, $ip, $status_code = 403, $strike_count = 0, $waf_mode = 'protecting' ) {
        if ( $waf_mode === 'learning' ) {
            $this->log_attack( "[Learning] Block bypass: $reason", $ip );
            return;
        }
        
        $this->log_attack( $reason, $ip );
        if ( $strike_count > 0 ) {
            $this->apply_strikes( $ip, $strike_count );
        }

        if ( $status_code === 429 ) {
            header( 'HTTP/1.1 429 Too Many Requests' );
            header( 'Status: 429 Too Many Requests' );
            header( 'Retry-After: 60' );
        } else {
            header( 'HTTP/1.1 403 Forbidden' );
            header( 'Status: 403 Forbidden' );
        }
        header( 'Cache-Control: no-store, no-cache, must-revalidate' );
        header( 'X-Nexura-Action: block' );
        
        $accept = $_SERVER['HTTP_ACCEPT'] ?? '';
        $content_type = $_SERVER['CONTENT_TYPE'] ?? '';
        if ( strpos( $accept, 'application/json' ) !== false || strpos( $content_type, 'application/json' ) !== false ) {
            header( 'Content-Type: application/json' );
            // Do NOT expose the rule name/reason to the attacker.
            echo json_encode( ['error' => 'Access Denied', 'code' => 'forbidden', 'status' => $status_code] );
        } else {
            echo '<!DOCTYPE html><html><head><title>Access Denied</title></head>';
            echo '<body style="font-family:system-ui, sans-serif; text-align:center; padding: 50px; background:#0f172a; color:#fff;">';
            echo '<h1 style="color:#ef4444;">Access Denied</h1>';
            echo '<p>Your request has been blocked by Nexura Security <strong>Endpoint WAF</strong>.</p>';
            // Intentionally omit $reason — do not leak which rule triggered to attacker.
            echo '<p style="font-size: 14px; color: #94a3b8;">Your IP: ' . htmlspecialchars( $ip ) . '</p>';
            echo '</body></html>';
        }
        exit;
    }

    /**
     * Record a strike against an IP and promote to ban when threshold is reached.
     *
     * Uses atomic temp-file + rename to avoid partial writes from concurrent
     * requests. On Windows rename() is not atomic, but the LOCK_EX on the temp
     * write still prevents the most common corruption scenario.
     */
    private function apply_strikes( $ip, $strike_count = 1 ) {
        // Behind a proxy we do not know, every visitor has the proxy's address. The request itself
        // is still blocked, but a ban would lock everyone out, the owner included.
        if ( self::is_behind_unknown_proxy( $ip ) ) {
            return;
        }

        $strikes_file = NEXURA_WAF_LOG_DIR . '/strikes.json';
        $tmp_file     = $strikes_file . '.tmp.' . getmypid();

        // Read current state.
        $strikes = [];
        if ( file_exists( $strikes_file ) ) {
            $raw = @file_get_contents( $strikes_file );
            if ( $raw !== false ) {
                $strikes = json_decode( $raw, true ) ?: [];
            }
        }

        // Expire entries older than 10 minutes.
        $ten_mins_ago = time() - 600;
        foreach ( $strikes as $s_ip => $data ) {
            if ( ! isset( $data['time'] ) || $data['time'] < $ten_mins_ago ) {
                unset( $strikes[ $s_ip ] );
            }
        }

        if ( ! isset( $strikes[ $ip ] ) ) {
            $strikes[ $ip ] = [ 'count' => 0, 'time' => time() ];
        }
        $strikes[ $ip ]['count'] += $strike_count;
        $strikes[ $ip ]['time']   = time();

        if ( $strikes[ $ip ]['count'] >= 5 ) {
            // Promote to permanent ban.
            $ban_file = NEXURA_WAF_LOG_DIR . '/banned_ips.json';
            $ban_tmp  = $ban_file . '.tmp.' . getmypid();

            $banned_ips = [];
            if ( file_exists( $ban_file ) ) {
                $raw = @file_get_contents( $ban_file );
                if ( $raw !== false ) {
                    $banned_ips = json_decode( $raw, true ) ?: [];
                }
            }
            $banned_ips[ $ip ] = time();

            // Atomic write: write to temp then rename.
            if ( @file_put_contents( $ban_tmp, json_encode( $banned_ips ), LOCK_EX ) !== false ) {
                @rename( $ban_tmp, $ban_file );
            } else {
                @unlink( $ban_tmp );
            }

            // Refresh APCu cache with the updated ban list.
            if ( function_exists( 'apcu_store' ) ) {
                apcu_store( 'nexura_banned_ips', $banned_ips, 3600 );
            }

            unset( $strikes[ $ip ] );
        }

        // Atomic write for strikes file.
        if ( @file_put_contents( $tmp_file, json_encode( $strikes ), LOCK_EX ) !== false ) {
            @rename( $tmp_file, $strikes_file );
        } else {
            @unlink( $tmp_file );
        }
    }

    /**
     * An attack agent tries one variation after another. Ten different blocked requests within five
     * minutes stop the visitor for a while. Repeating the same form does not count twice, and people
     * who are signed in (page builders can trip a rule) are never stopped this way.
     */
    private function count_blocked_attempt( $ip ) {
        foreach ( array_keys( $_COOKIE ) as $name ) {
            if ( 0 === strpos( (string) $name, 'wordpress_logged_in_' ) ) {
                return;
            }
        }
        $body = (string) @file_get_contents( 'php://input', false, null, 0, 32768 );
        $key  = ( $_SERVER['REQUEST_URI'] ?? '' ) . '|' . $body . '|' . json_encode( $_POST ); // phpcs:ignore WordPress.Security.NonceVerification
        if ( self::record_suspicion( $ip, $key, 6 ) ) {
            self::add_temp_block( $ip, 'Many different attack attempts' );
        }
    }

    /** Points within SUSPICION_WINDOW seconds that lead to a temporary block. */
    const SUSPICION_LIMIT  = 60;
    const SUSPICION_WINDOW = 300;
    const TEMP_BLOCK_TIME  = 900;

    /** Reads a file, or '' when there is none. A silenced warning would still show up in other plugins' error logs. */
    private static function read_file( $file ) {
        return is_file( $file ) ? (string) @file_get_contents( $file ) : '';
    }

    /**
     * Small data files. They start with "exit", so their content is never shown on any web server.
     */
    private static function read_data( $name ) {
        $raw = self::read_file( NEXURA_WAF_LOG_DIR . '/' . $name . '.php' );
        $pos = is_string( $raw ) ? strpos( $raw, "\n" ) : false;
        $data = false === $pos ? null : json_decode( substr( $raw, $pos + 1 ), true );
        return is_array( $data ) ? $data : [];
    }

    private static function write_data( $name, $data ) {
        if ( ! is_dir( NEXURA_WAF_LOG_DIR ) ) {
            return false;
        }
        $file = NEXURA_WAF_LOG_DIR . '/' . $name . '.php';
        $tmp  = $file . '.' . getmypid() . '.tmp';
        if ( @file_put_contents( $tmp, "<?php exit; ?>\n" . json_encode( $data ), LOCK_EX ) === false ) {
            return false;
        }
        if ( ! @rename( $tmp, $file ) ) {
            @unlink( $tmp );
            return false;
        }
        return true;
    }

    /**
     * Count a suspicious request. Each different request counts once.
     *
     * @return bool True when the visitor has reached the limit.
     */
    public static function record_suspicion( $ip, $key, $points ) {
        if ( ! filter_var( $ip, FILTER_VALIDATE_IP ) || in_array( $ip, [ '127.0.0.1', '::1', $_SERVER['SERVER_ADDR'] ?? '' ], true ) ) {
            return false;
        }
        $now  = time();
        $data = self::read_data( 'probes' );
        foreach ( $data as $k => $row ) {
            if ( ! isset( $row['start'] ) || $now - $row['start'] > self::SUSPICION_WINDOW ) {
                unset( $data[ $k ] );
            }
        }
        $row  = $data[ $ip ] ?? [ 'start' => $now, 'score' => 0, 'seen' => [] ];
        $hash = substr( md5( $key ), 0, 8 );
        if ( ! in_array( $hash, $row['seen'], true ) ) {
            $row['seen'][] = $hash;
            $row['score'] += (int) $points;
        }
        $reached = $row['score'] >= self::SUSPICION_LIMIT;
        if ( $reached ) {
            unset( $data[ $ip ] );
        } else {
            $data[ $ip ] = $row;
        }
        if ( count( $data ) > 500 ) {
            $data = array_slice( $data, -500, null, true );
        }
        self::write_data( 'probes', $data );
        return $reached;
    }

    /**
     * Stop a visitor for TEMP_BLOCK_TIME seconds. The block ends by itself.
     */
    public static function add_temp_block( $ip, $reason ) {
        if ( self::is_behind_unknown_proxy( $ip ) ) {
            return false;
        }
        $now    = time();
        $blocks = array_filter( self::read_data( 'temp-blocks' ), function ( $b ) use ( $now ) {
            return isset( $b['until'] ) && $b['until'] > $now;
        } );
        $blocks[ $ip ] = [ 'until' => $now + self::TEMP_BLOCK_TIME, 'reason' => $reason ];
        return self::write_data( 'temp-blocks', array_slice( $blocks, -1000, null, true ) );
    }

    private static function is_temp_blocked( $ip ) {
        $blocks = self::read_data( 'temp-blocks' );
        return isset( $blocks[ $ip ]['until'] ) && $blocks[ $ip ]['until'] > time();
    }

    /**
     * True when the request was forwarded by a proxy or CDN that is not configured as trusted.
     */
    public static function is_behind_unknown_proxy( $ip ) {
        if ( $ip !== trim( $_SERVER['REMOTE_ADDR'] ?? '' ) ) {
            return false; // The real address was already read from a trusted proxy.
        }
        foreach ( [ 'HTTP_X_FORWARDED_FOR', 'HTTP_X_REAL_IP', 'HTTP_X_SUCURI_CLIENTIP', 'HTTP_TRUE_CLIENT_IP', 'HTTP_FASTLY_CLIENT_IP' ] as $header ) {
            foreach ( explode( ',', (string) ( $_SERVER[ $header ] ?? '' ) ) as $hop ) {
                $hop = trim( $hop );
                if ( $hop !== $ip && filter_var( $hop, FILTER_VALIDATE_IP ) ) {
                    return true;
                }
            }
        }
        return false;
    }

    /**
     * Every address the firewall is refusing now: ip => [ until, reason ].
     */
    public static function get_blocked_ips() {
        $list = [];
        $now  = time();
        $bans = json_decode( self::read_file( NEXURA_WAF_LOG_DIR . '/banned_ips.json' ), true );
        foreach ( is_array( $bans ) ? $bans : [] as $ip => $since ) {
            if ( (int) $since + 2592000 > $now ) {
                $list[ $ip ] = [ 'until' => (int) $since + 2592000, 'reason' => 'Repeated attacks' ];
            }
        }
        foreach ( self::read_data( 'temp-blocks' ) as $ip => $block ) {
            if ( ! isset( $list[ $ip ] ) && isset( $block['until'] ) && $block['until'] > $now ) {
                $list[ $ip ] = $block;
            }
        }
        return $list;
    }

    /**
     * Let an address in again.
     */
    public static function unblock_ip( $ip ) {
        foreach ( [ 'temp-blocks', 'probes' ] as $name ) {
            $data = self::read_data( $name );
            if ( isset( $data[ $ip ] ) ) {
                unset( $data[ $ip ] );
                self::write_data( $name, $data );
            }
        }
        foreach ( [ 'banned_ips', 'strikes' ] as $name ) {
            $file = NEXURA_WAF_LOG_DIR . '/' . $name . '.json';
            $data = json_decode( self::read_file( $file ), true );
            if ( is_array( $data ) && isset( $data[ $ip ] ) ) {
                unset( $data[ $ip ] );
                @file_put_contents( $file, json_encode( $data ), LOCK_EX );
            }
        }
        if ( function_exists( 'apcu_delete' ) ) {
            apcu_delete( 'nexura_banned_ips' );
        }
    }

    private function log_attack( $reason, $ip ) {
        // Delegate to WordPress DB Logger if available
        if ( class_exists( '\\Nexura_Security\\Attack_Logger' ) ) {
            \Nexura_Security\Attack_Logger::log_attack( $ip, 'WAF BLOCK: ' . $reason, 'BLOCKED' );
        }

        if ( ! is_dir( NEXURA_WAF_LOG_DIR ) ) {
            @mkdir( NEXURA_WAF_LOG_DIR, 0750, true );

            // --- Protect log directory from direct browser access ---

            // Apache: deny all HTTP access
            $htaccess = NEXURA_WAF_LOG_DIR . '/.htaccess';
            if ( ! file_exists( $htaccess ) ) {
                @file_put_contents(
                    $htaccess,
                    "# Nexura Security — deny direct web access to WAF log files\n"
                    . "<IfModule mod_authz_core.c>\n    Require all denied\n</IfModule>\n"
                    . "<IfModule !mod_authz_core.c>\n    Order deny,allow\n    Deny from all\n</IfModule>\n",
                    LOCK_EX
                );
            }

            // Nginx / any server: a PHP index that returns 403
            $index = NEXURA_WAF_LOG_DIR . '/index.php';
            if ( ! file_exists( $index ) ) {
                @file_put_contents(
                    $index,
                    "<?php http_response_code(403); exit;\n",
                    LOCK_EX
                );
            }
        }
        
        $country = $_SERVER['HTTP_CF_IPCOUNTRY'] ?? 'Unknown';
        $country = preg_replace( '/[^A-Za-z]/', '', $country );
        
        $file = NEXURA_WAF_LOG_DIR . '/attack_log.json';
        $attacks = file_exists( $file ) ? ( json_decode( @file_get_contents( $file ), true ) ?: [] ) : [];
        
        if ( count( $attacks ) > 100 ) {
            array_shift( $attacks );
        }
        
        $attacks[] = [
            'time'    => time(),
            'ip'      => $ip,
            'reason'  => $reason,
            'country' => $country,
            'uri'     => isset( $_SERVER['REQUEST_URI'] )
                ? preg_replace( '/[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]/', '', $_SERVER['REQUEST_URI'] )
                : 'Unknown'
        ];
        
        @file_put_contents( $file, json_encode( $attacks ), LOCK_EX );

        if ( strpos( $reason, 'Monitor:' ) !== 0 && strpos( $reason, '[Learning]' ) !== 0 ) {
            $this->count_block( $country );
        }
    }

    /**
     * Blocked requests per day and country, for WAF Analytics. Keeps 30 days, no addresses.
     */
    private function count_block( $country ) {
        $file  = NEXURA_WAF_LOG_DIR . '/waf_daily_stats.json';
        $stats = json_decode( self::read_file( $file ), true );
        $stats = is_array( $stats ) ? $stats : [];
        $day   = gmdate( 'Y-m-d' );
        $row   = $stats[ $day ] ?? [ 'total' => 0, 'countries' => [] ];

        $row['total']++;
        $row['countries'][ $country ] = ( $row['countries'][ $country ] ?? 0 ) + 1;
        $stats[ $day ]                = $row;

        krsort( $stats );
        @file_put_contents( $file, json_encode( array_slice( $stats, 0, 30, true ) ), LOCK_EX );
    }

    /**
     * Fixed-window rate limiter.
     *
     * Stores [hits, window_start] so that the 60-second window is anchored to the
     * FIRST request in that window, not reset on every subsequent request (which
     * would create an infinite sliding expiry that never expires for active users).
     */
    private function check_rate_limit( $ip ) {
        if ( ! function_exists( 'apcu_fetch' ) ) {
            return false; // APCu unavailable — skip silently.
        }
        // Behind an unknown proxy all visitors share one address; the normal limit would refuse a whole
        // busy shop. Not unlimited, because an attacker can send such proxy headers too.
        $limit = self::is_behind_unknown_proxy( $ip ) ? 10 * $this->rate_limit_hits : $this->rate_limit_hits;

        $key  = 'nexura_waf_rate_' . md5( $ip );
        $data = apcu_fetch( $key );
        $now  = time();

        if ( $data === false || ( $now - $data['start'] ) >= $this->rate_limit_window ) {
            // New window: store hit count and window start timestamp.
            apcu_store( $key, [ 'hits' => 1, 'start' => $now ], $this->rate_limit_window + 5 );
            return false;
        }

        $data['hits']++;
        apcu_store( $key, $data, max( 1, $this->rate_limit_window - ( $now - $data['start'] ) + 5 ) );

        return $data['hits'] > $limit;
    }

    private function check_geo_block( $ip ) {
        if ( empty( $this->settings['is_pro'] ) ) return false;

        $blocked_file = NEXURA_WAF_LOG_DIR . '/blocked_countries.json';
        if ( ! file_exists( $blocked_file ) ) return false;
        $blocked_countries = json_decode( @file_get_contents( $blocked_file ), true ) ?: [];
        if ( empty( $blocked_countries ) ) return false;

        // HTTP_CF_IPCOUNTRY is only meaningful when the request actually came
        // through Cloudflare. Without this check an attacker can spoof any country
        // code with a custom header and bypass geo-blocking entirely.
        $country_code = self::trusted_country_code( $this->is_cloudflare_ip( trim( $_SERVER['REMOTE_ADDR'] ?? '' ) ) );

        if ( empty( $country_code ) ) return false;
        return in_array( $country_code, $blocked_countries, true );
    }

    /**
     * Visitor country from a source a visitor cannot fake:
     *  - Cloudflare's CF-IPCountry, only when the request really came from Cloudflare;
     *  - GeoIP variables set by the web server itself (LiteSpeed, nginx/Apache GeoIP and
     *    MaxMind modules). These are not HTTP_* headers, so clients cannot inject them.
     * Returns '' when the country is unknown.
     */
    public static function trusted_country_code( $via_cloudflare ) {
        $candidates = [];
        if ( $via_cloudflare ) {
            $candidates[] = $_SERVER['HTTP_CF_IPCOUNTRY'] ?? '';
        }
        foreach ( [ 'GEOIP_COUNTRY_CODE', 'MM_COUNTRY_CODE', 'GEOIP2_COUNTRY_CODE', 'COUNTRY_CODE' ] as $var ) {
            $candidates[] = $_SERVER[ $var ] ?? '';
        }
        foreach ( $candidates as $code ) {
            $code = strtoupper( preg_replace( '/[^A-Za-z]/', '', (string) $code ) );
            if ( 2 === strlen( $code ) && 'XX' !== $code && 'T1' !== $code ) {
                return $code;
            }
        }
        return '';
    }

    private function check_custom_rules( $ip ) {
        $rules_file = NEXURA_WAF_LOG_DIR . '/custom_rules.json';
        if ( ! file_exists( $rules_file ) ) return false;
        $rules = json_decode( @file_get_contents( $rules_file ), true ) ?: [];
        if ( empty( $rules ) ) return false;

        $user_agent = strtolower( $_SERVER['HTTP_USER_AGENT'] ?? '' );
        $uri        = strtolower( $_SERVER['REQUEST_URI'] ?? '' );

        foreach ( $rules as $rule ) {
            if ( ! isset( $rule['action'], $rule['match_type'], $rule['match_value'] ) ) continue;
            $value = strtolower( $rule['match_value'] );
            $is_match = false;
            switch ( $rule['match_type'] ) {
                case 'ip':
                    if ( $ip === $rule['match_value'] ) $is_match = true;
                    break;
                case 'user_agent':
                    if ( strpos( $user_agent, $value ) !== false ) $is_match = true;
                    break;
                case 'uri':
                    if ( strpos( $uri, $value ) !== false ) $is_match = true;
                    break;
            }
            if ( $is_match ) {
                return ( $rule['action'] === 'block' );
            }
        }
        return false;
    }

    /**
     * Returns the real visitor IP using only PHP native functions.
     * CF-Connecting-IP is only trusted when the request originates from a
     * known Cloudflare IP range (prevents header-spoofing bypasses).
     * X-Real-IP is only trusted when REMOTE_ADDR is in the configurable
     * trusted_proxies list (falls back to private-IP detection).
     * No WordPress functions are used here — safe for early-bootstrap execution.
     */
    private function get_ip() {
        $remote_addr = trim( $_SERVER['REMOTE_ADDR'] ?? '' );

        // Trust CF-Connecting-IP only when the TCP connection comes from Cloudflare.
        if ( ! empty( $_SERVER['HTTP_CF_CONNECTING_IP'] ) && $this->is_cloudflare_ip( $remote_addr ) ) {
            $cf_ip = filter_var( trim( $_SERVER['HTTP_CF_CONNECTING_IP'] ), FILTER_VALIDATE_IP );
            if ( $cf_ip !== false ) {
                return $cf_ip;
            }
        }

        // X-Real-IP: trust only when REMOTE_ADDR is a configured trusted proxy.
        // Falls back to private-IP heuristic when no list is configured.
        if ( $this->is_trusted_proxy( $remote_addr ) ) {
            if ( ! empty( $_SERVER['HTTP_X_FORWARDED_FOR'] ) ) {
                // Right-most hop was appended by our proxy; the left side is client-controlled.
                foreach ( array_reverse( array_map( 'trim', explode( ',', (string) $_SERVER['HTTP_X_FORWARDED_FOR'] ) ) ) as $hop ) {
                    if ( filter_var( $hop, FILTER_VALIDATE_IP ) && ! $this->is_trusted_proxy( $hop ) ) {
                        return $hop;
                    }
                }
            }
            if ( ! empty( $_SERVER['HTTP_X_REAL_IP'] ) ) {
                $real_ip = filter_var( trim( $_SERVER['HTTP_X_REAL_IP'] ), FILTER_VALIDATE_IP );
                if ( $real_ip !== false && ! $this->is_trusted_proxy( $real_ip ) ) {
                    return $real_ip;
                }
            }
        }

        // Fall back to the TCP-level address — always available, never spoofable.
        $ip = filter_var( $remote_addr, FILTER_VALIDATE_IP );
        return ( $ip !== false ) ? $ip : '';
    }

    /**
     * Returns true when $ip is a known trusted reverse proxy.
     *
     * SECURITY: When no trusted_proxies list is configured we do NOT fall back
     * to a private-IP heuristic. A private REMOTE_ADDR does not guarantee the
     * host is a trusted proxy — it could be any machine on the same LAN.
     * Falling back silently would allow any local machine to spoof X-Real-IP.
     *
     * Admins must explicitly set trusted_proxies in waf_settings.json:
     *   { "trusted_proxies": ["127.0.0.1/32", "10.0.0.1/32"] }
     */
    private function is_trusted_proxy( string $ip ): bool {
        // Same-server reverse proxy (nginx -> Apache, Varnish, LiteSpeed): loopback
        // cannot be spoofed by a remote client. Without this every visitor is 127.0.0.1
        // and one ban would block the whole site.
        if ( '127.0.0.1' === $ip || '::1' === $ip ) {
            return true;
        }

        $trusted = $this->settings['trusted_proxies'] ?? [];

        if ( empty( $trusted ) || ! is_array( $trusted ) ) {
            return false; // No explicit list — refuse to guess other private addresses.
        }

        foreach ( $trusted as $cidr ) {
            if ( strpos( $cidr, '/' ) === false ) {
                $cidr .= ( strpos( $cidr, ':' ) !== false ) ? '/128' : '/32';
            }
            if ( $this->ip_in_cidr( $ip, $cidr ) ) {
                return true;
            }
        }

        return false;
    }

    /**
     * Returns true when $ip falls within a known Cloudflare IPv4/IPv6 CIDR.
     * List source: https://www.cloudflare.com/ips/  (updated 2026-06)
     */
    private function is_cloudflare_ip( string $ip ): bool {
        $cf_ranges = [
            // IPv4
            '173.245.48.0/20', '103.21.244.0/22', '103.22.200.0/22',
            '103.31.4.0/22',   '141.101.64.0/18', '108.162.192.0/18',
            '190.93.240.0/20', '188.114.96.0/20', '197.234.240.0/22',
            '198.41.128.0/17', '162.158.0.0/15',  '104.16.0.0/13',
            '104.24.0.0/14',   '172.64.0.0/13',   '131.0.72.0/22',
            // IPv6
            '2400:cb00::/32', '2606:4700::/32', '2803:f800::/32',
            '2405:b500::/32', '2405:8100::/32', '2a06:98c0::/29',
            '2c0f:f248::/32',
        ];

        foreach ( $cf_ranges as $cidr ) {
            if ( $this->ip_in_cidr( $ip, $cidr ) ) {
                return true;
            }
        }
        return false;
    }

    /** Returns true when $ip is a private or loopback address. */
    private function is_private_ip( string $ip ): bool {
        return filter_var(
            $ip,
            FILTER_VALIDATE_IP,
            FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE
        ) === false;
    }

    /** Pure-PHP CIDR membership test — no extensions required. */
    private function ip_in_cidr( string $ip, string $cidr ): bool {
        list( $subnet, $bits ) = explode( '/', $cidr );
        $bits = (int) $bits;

        if ( strpos( $ip, ':' ) !== false ) {
            // IPv6
            $ip_bin     = inet_pton( $ip );
            $subnet_bin = inet_pton( $subnet );
            if ( $ip_bin === false || $subnet_bin === false ) return false;
            $mask = str_repeat( "\xff", (int) ( $bits / 8 ) )
                  . ( $bits % 8 ? chr( 0xff & ( 0xff << ( 8 - $bits % 8 ) ) ) : '' )
                  . str_repeat( "\x00", 16 - (int) ceil( $bits / 8 ) );
            return ( $ip_bin & $mask ) === ( $subnet_bin & $mask );
        }

        // IPv4
        $ip_long     = ip2long( $ip );
        $subnet_long = ip2long( $subnet );
        if ( $ip_long === false || $subnet_long === false ) return false;
        $mask_long = $bits === 0 ? 0 : ( -1 << ( 32 - $bits ) );
        return ( $ip_long & $mask_long ) === ( $subnet_long & $mask_long );
    }
}

if ( ! function_exists( 'nexura_run_endpoint_waf' ) ) {
    function nexura_run_endpoint_waf() {
        try {
            $waf = new NEXURA_Endpoint_WAF();
            $waf->run();
        } catch ( \Throwable $e ) {
            // Fail-open safety: WAF errors must never crash the site.
            // Log to PHP error log so developers can diagnose silent failures.
            // This does NOT expose information to end-users.
            error_log(
                '[Nexura WAF] Unexpected error — WAF skipped. '
                . get_class( $e ) . ': ' . $e->getMessage()
                . ' in ' . $e->getFile() . ':' . $e->getLine()
            );
        }
    }
}
// The plugin loads this file without running it when a trusted editor is signed in.
if ( ! defined( 'NEXURA_WAF_LOAD_ONLY' ) ) {
    nexura_run_endpoint_waf();
}
