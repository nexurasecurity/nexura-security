<?php
namespace Nexura_Security;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Class Probe_Guard
 *
 * Automated attack tools (AI agents such as ARTEX, and ordinary scanners) first map a website by
 * asking for many addresses that do not exist. People and search engines do not do that.
 * This class counts such requests per visitor and hands the visitor to the firewall for a short,
 * self-expiring block. The firewall then answers before WordPress loads.
 */
class Probe_Guard {

	/** Files that only a scanner asks for. */
	const SENSITIVE = '~(?:/\.(?:env|git|svn|hg|aws|ssh|vscode|npmrc|htpasswd)(?:[/.]|$)|/wp-config[^/]*\.(?:bak|old|orig|save|swp|txt|zip)|/wp-config\.php[^/]+$|/(?:backup|dump|database|db|site|www|public_html|wordpress)[\w.-]*\.(?:sql|zip|tar|gz|tgz|rar|7z|bak)$|\.sql(?:\.gz|\.zip)?$|/(?:phpinfo|info|adminer[\w.-]*|shell|cmd|eval-stdin)\.php$|/(?:phpmyadmin|pma|actuator|cgi-bin|server-status)(?:/|$)|/id_rsa|/debug\.log$|/composer\.(?:json|lock)$|\.(?:jsp|jspx|aspx?|cgi)$|/zz+[-_]?(?:nonexistent|notexist))~i';

	/** Missing images, styles and fonts are a fault of the page, not of the visitor. */
	const STATIC_FILE = '~\.(?:jpe?g|png|gif|webp|avif|svg|ico|css|js|woff2?|ttf|eot|otf|mp[34]|webm|ogg|pdf)$~i';

	/** Crawlers that may follow many old links. Their names are verified through DNS. */
	const SEARCH_BOTS = [
		'googlebot'   => [ '.googlebot.com', '.google.com' ],
		'bingbot'     => [ '.search.msn.com' ],
		'applebot'    => [ '.applebot.apple.com' ],
		'yandex'      => [ '.yandex.ru', '.yandex.net', '.yandex.com' ],
		'baiduspider' => [ '.baidu.com', '.baidu.jp' ],
	];

	public function init() {
		add_action( 'template_redirect', [ $this, 'on_page' ], 0 );
		add_filter( 'rest_post_dispatch', [ $this, 'on_rest' ], 10, 1 );
	}

	/** A page that does not exist. */
	public function on_page() {
		if ( is_404() ) {
			$this->count_request();
		}
	}

	/**
	 * A REST route that does not exist.
	 *
	 * @param mixed $response REST response.
	 * @return mixed The unchanged response.
	 */
	public function on_rest( $response ) {
		if ( $response instanceof \WP_REST_Response && 404 === $response->get_status() ) {
			$data = $response->get_data();
			if ( is_array( $data ) && isset( $data['code'] ) && 'rest_no_route' === $data['code'] ) {
				$this->count_request();
			}
		}
		return $response;
	}

	/**
	 * How suspicious a missing address is.
	 *
	 * @param string $path URL path.
	 * @return int Points; 0 = ignore.
	 */
	public static function score_path( $path ) {
		if ( preg_match( self::SENSITIVE, $path ) ) {
			return 6;
		}
		return preg_match( self::STATIC_FILE, $path ) ? 0 : 1;
	}

	private function count_request() {
		if ( is_user_logged_in() || ! class_exists( '\NEXURA_Endpoint_WAF', false ) || ! method_exists( '\NEXURA_Endpoint_WAF', 'record_suspicion' ) ) {
			return;
		}
		$mode = (string) get_option( 'NEXURA_enable_waf', 'protecting' );
		if ( in_array( $mode, [ '0', '', 'disabled' ], true ) || ! get_option( 'NEXURA_enable_bot_protection', 1 ) ) {
			return;
		}
		$uri   = isset( $_SERVER['REQUEST_URI'] ) ? sanitize_text_field( wp_unslash( $_SERVER['REQUEST_URI'] ) ) : '';
		$path  = rawurldecode( (string) wp_parse_url( $uri, PHP_URL_PATH ) );
		$score = self::score_path( $path );
		$ip    = Attack_Logger::get_client_ip();
		if ( 0 === $score || apply_filters( 'nexura_skip_probe_guard', false, $ip, $path ) ) {
			return;
		}
		if ( ! \NEXURA_Endpoint_WAF::record_suspicion( $ip, strtolower( $path ), $score ) ) {
			return; // Limit not reached.
		}
		$agent = isset( $_SERVER['HTTP_USER_AGENT'] ) ? sanitize_text_field( wp_unslash( $_SERVER['HTTP_USER_AGENT'] ) ) : '';
		if ( self::is_real_search_bot( $ip, $agent ) ) {
			return;
		}
		$blocked = 'learning' !== $mode && \NEXURA_Endpoint_WAF::add_temp_block( $ip, 'Rapid probing for missing or sensitive files' );
		Attack_Logger::log_attack( $ip, 'Automated Probing (many missing or sensitive addresses)', $blocked ? 'Blocked for 15 minutes' : 'Logged only' );
	}

	/**
	 * True when the visitor really is the search engine it says it is. Only asked once a visitor has
	 * reached the limit, so normal traffic never waits for DNS.
	 *
	 * @param string $ip    Visitor address.
	 * @param string $agent User agent.
	 * @return bool
	 */
	public static function is_real_search_bot( $ip, $agent ) {
		foreach ( self::SEARCH_BOTS as $name => $domains ) {
			if ( false === stripos( $agent, $name ) ) {
				continue;
			}
			$host = (string) gethostbyaddr( $ip );
			if ( '' === $host || $host === $ip ) {
				// No name. When DNS itself is not working we cannot tell, so we never block.
				return 'crawl-66-249-66-1.googlebot.com' === gethostbyname( 'crawl-66-249-66-1.googlebot.com' );
			}
			foreach ( $domains as $domain ) {
				if ( substr( strtolower( $host ), -strlen( $domain ) ) === $domain ) {
					// IPv6 has no simple forward lookup here; the name alone is accepted.
					return false !== strpos( $ip, ':' ) || gethostbyname( $host ) === $ip;
				}
			}
			return false;
		}
		return false;
	}
}
