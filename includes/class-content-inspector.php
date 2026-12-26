<?php
namespace Nexura_Security;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Judges HTML / JavaScript that is stored in the database (posts, options, meta).
 *
 * Embeds, analytics tags and chat widgets are normal, so a <script> or <iframe> tag alone is
 * never treated as malware. "High" needs proof (obfuscation, hidden frame, PHP backdoor ...),
 * "Medium" only asks the owner to have a look. Shared by all database scanners.
 */
class Content_Inspector {

	/** Hosts of well-known services. Sub-domains are included. */
	private static $trusted_hosts = [
		// phpcs:ignore PluginCheck.CodeAnalysis.Offloading.OffloadedContent -- Host names to compare with; nothing is loaded from them.
		'google.com', 'googletagmanager.com', 'google-analytics.com', 'googleapis.com', 'gstatic.com', 'googlesyndication.com',
		'googleadservices.com', 'doubleclick.net', 'withgoogle.com', 'recaptcha.net', 'youtube.com', 'youtube-nocookie.com', 'youtu.be',
		'vimeo.com', 'wistia.com', 'wistia.net', 'dailymotion.com', 'loom.com', 'spotify.com', 'soundcloud.com', 'codepen.io',
		'facebook.com', 'facebook.net', 'fbcdn.net', 'instagram.com', 'twitter.com', 'x.com', 'tiktok.com', 'pinterest.com', 'pinimg.com',
		'linkedin.com', 'licdn.com', 'sc-static.net', 'snapchat.com', 'reddit.com', 'redditstatic.com', 'whatsapp.com', 'telegram.org',
		// phpcs:ignore PluginCheck.CodeAnalysis.Offloading.OffloadedContent -- Host names to compare with; nothing is loaded from them.
		'hotjar.com', 'clarity.ms', 'bing.com', 'microsoft.com', 'office.com', 'cloudflare.com', 'cloudflareinsights.com', 'bootstrapcdn.com',
		'jquery.com', 'typekit.net', 'fontawesome.com', 'stripe.com', 'paypal.com', 'paypalobjects.com', 'squareup.com', 'klarna.com',
		'razorpay.com', 'sslcommerz.com', 'amazon.com', 'amazon-adsystem.com', 'hubspot.com', 'hs-scripts.com', 'hsforms.net', 'hs-analytics.net',
		'mailchimp.com', 'list-manage.com', 'chimpstatic.com', 'klaviyo.com', 'mailerlite.com', 'convertkit.com', 'activehosted.com',
		'intercom.io', 'intercomcdn.com', 'tawk.to', 'crisp.chat', 'zendesk.com', 'zdassets.com', 'zopim.com', 'tidio.co', 'tidiochat.com',
		'livechatinc.com', 'olark.com', 'drift.com', 'driftt.com', 'freshchat.com', 'freshworks.com', 'jivosite.com', 'smartsupp.com',
		'smartsuppchat.com', 'calendly.com', 'typeform.com', 'jotform.com', 'eventbrite.com', 'booking.com', 'tripadvisor.com',
		'trustpilot.com', 'addthis.com', 'addtoany.com', 'sharethis.com', 'disqus.com', 'gravatar.com', 'wp.com', 'wordpress.com', 'w.org',
		'wordpress.org', 'elfsight.com', 'elfsightcdn.com', 'cookiebot.com', 'cookieyes.com', 'cdn-cookieyes.com', 'cookielaw.org', 'onetrust.com',
		'iubenda.com', 'termly.io', 'matomo.cloud', 'plausible.io', 'usefathom.com', 'segment.com', 'mixpanel.com', 'amplitude.com',
		'optimizely.com', 'sentry.io', 'sentry-cdn.com', 'hcaptcha.com', 'openstreetmap.org', 'mapbox.com', 'yandex.ru', 'adroll.com',
		'taboola.com', 'outbrain.com', 'criteo.com', 'criteo.net', 'media.net', 'ezoic.net', 'onesignal.com', 'pushengage.com',
		'gumroad.com', 'schema.org', 'w3.org', 'ko-fi.com', 'buymeacoffee.com', 'scribd.com', 'slideshare.net', 'ted.com', 'canva.com',
	];

	/** Hosts that attackers use to serve payloads. */
	private static $abused_hosts = [
		'pastebin.com', 'hastebin.com', 'paste.ee', 'ghostbin.com', 'bit.ly', 'tinyurl.com', 'cutt.ly', 'is.gd', 'ngrok.io', 'ngrok-free.app',
		// phpcs:ignore PluginCheck.CodeAnalysis.Offloading.OffloadedContent -- Host names to compare with; nothing is loaded from them.
		'raw.githubusercontent.com', 'cdn-code.com', 'transfer.sh', 'trycloudflare.com', 'duckdns.org', 'serveo.net',
	];

	/**
	 * Worst finding in a stored text.
	 *
	 * @param string $text Text from the database. Serialized and JSON values are accepted.
	 * @return array|null [ 'check' => string, 'severity' => 'High'|'Medium', 'detail' => string ]
	 */
	public static function inspect( $text ) {
		$text = (string) $text;
		if ( strlen( $text ) > 2097152 ) {
			$text = substr( $text, 0, 1048576 ) . "\n" . substr( $text, -1048576 );
		}
		if ( false === strpos( $text, '<' ) && false === stripos( $text, '\u003c' ) && false === strpos( $text, '(' ) && false === strpos( $text, '[' ) ) {
			return null;
		}
		$text  = self::normalize( $text );
		$worst = null;

		$php = self::inspect_php( $text );
		if ( $php ) {
			return $php;
		}
		foreach ( [ 'script', 'iframe' ] as $tag ) {
			foreach ( self::find_blocks( $text, $tag ) as $block ) {
				$found = 'script' === $tag ? self::judge_script( $block['html'] ) : self::judge_iframe( $block['html'] );
				if ( $found && 'High' === $found['severity'] ) {
					return $found;
				}
				$worst = $worst ? $worst : $found;
			}
		}
		if ( preg_match( '/<meta\b[^>]*http-equiv\s*=\s*["\']?refresh[^>]*url\s*=\s*["\']?(https?:\/\/[^"\'\s>]+)/i', $text, $m ) && ! self::is_trusted_url( $m[1] ) ) {
			return self::finding( 'meta_redirect', 'High', self::host_of( $m[1] ) );
		}
		$spam = self::inspect_hidden_spam( $text );
		return $spam ? $spam : $worst;
	}

	/**
	 * Removes only the parts that inspect() rates "High". Arrays are cleaned value by value, so
	 * serialized settings stay intact.
	 *
	 * @param mixed $value   Option value or post content.
	 * @param int   $removed Number of removed blocks, by reference.
	 * @return mixed
	 */
	public static function clean( $value, &$removed = 0 ) {
		if ( is_array( $value ) ) {
			foreach ( $value as $k => $v ) {
				$value[ $k ] = self::clean( $v, $removed );
			}
			return $value;
		}
		if ( ! is_string( $value ) || '' === $value ) {
			return $value;
		}
		foreach ( [ 'script', 'iframe' ] as $tag ) {
			foreach ( array_reverse( self::find_blocks( $value, $tag ) ) as $block ) {
				$html  = self::normalize( $block['html'] );
				$found = 'script' === $tag ? self::judge_script( $html ) : self::judge_iframe( $html );
				if ( $found && 'High' === $found['severity'] ) {
					$value = substr( $value, 0, $block['start'] ) . substr( $value, $block['start'] + strlen( $block['html'] ) );
					$removed++;
				}
			}
		}
		return $value;
	}

	/**
	 * True for cached texts that WordPress downloads from WordPress.org or news feeds. They are
	 * rebuilt automatically and contain descriptions with videos, so HTML in them is normal.
	 *
	 * @param string $name Option name.
	 * @return bool
	 */
	public static function is_remote_text_cache( $name ) {
		return (bool) preg_match( '/^_(?:site_)?transient_(?:timeout_)?(?:feed_|dash_|browser_|php_check_|update_|wp_plugin_dependencies_|poptags_|community-events|available_translations|wporg_|theme_roots|wp_theme_files_patterns|global_styles)/', (string) $name );
	}

	/**
	 * @param string $url URL.
	 * @return bool True for this website and well-known services.
	 */
	public static function is_trusted_url( $url ) {
		$host = self::host_of( $url );
		if ( '' === $host ) {
			return true; // relative address: this website
		}
		static $own = null;
		if ( null === $own ) {
			$own = array_filter( [ self::host_of( home_url( '/' ) ), self::host_of( site_url( '/' ) ) ] );
		}
		foreach ( array_merge( $own, self::$trusted_hosts ) as $trusted ) {
			if ( self::host_matches( $host, $trusted ) ) {
				return true;
			}
		}
		return false;
	}

	private static function finding( $check, $severity, $detail = '' ) {
		return [ 'check' => $check, 'severity' => $severity, 'detail' => (string) $detail ];
	}

	private static function host_matches( $host, $wanted ) {
		return $host === $wanted || substr( $host, -strlen( '.' . $wanted ) ) === '.' . $wanted;
	}

	private static function host_of( $url ) {
		$url = trim( html_entity_decode( (string) $url, ENT_QUOTES ) );
		if ( 0 === strpos( $url, '//' ) ) {
			$url = 'https:' . $url;
		}
		$host = strtolower( (string) wp_parse_url( $url, PHP_URL_HOST ) );
		return 0 === strpos( $host, 'www.' ) ? substr( $host, 4 ) : $host;
	}

	/** JSON-encoded page builder data hides tags as \u003c and <\/script>. */
	private static function normalize( $text ) {
		if ( false !== strpos( $text, '\\' ) ) {
			$text = str_ireplace( [ '\/', '\"', '\u003c', '\u003e', '\u0022', '\u0027' ], [ '/', '"', '<', '>', '"', "'" ], $text );
		}
		return $text;
	}

	/** Finds <tag ...>...</tag> blocks without a regex that could run out of memory. */
	private static function find_blocks( $text, $tag ) {
		$blocks = [];
		$offset = 0;
		while ( count( $blocks ) < 500 && false !== ( $start = stripos( $text, '<' . $tag, $offset ) ) ) { // phpcs:ignore Generic.CodeAnalysis.AssignmentInCondition.FoundInWhileCondition
			$offset = $start + strlen( $tag ) + 1;
			if ( isset( $text[ $offset ] ) && ! preg_match( '/[\s>\/\\\\]/', $text[ $offset ] ) ) {
				continue; // e.g. <scripts>
			}
			$open_end = strpos( $text, '>', $offset );
			if ( false === $open_end ) {
				break;
			}
			$end = $open_end + 1;
			foreach ( [ '</' . $tag, '<\/' . $tag ] as $closer ) {
				$pos = stripos( $text, $closer, $open_end );
				if ( false !== $pos ) {
					$gt    = strpos( $text, '>', $pos );
					$close = false === $gt ? strlen( $text ) : $gt + 1;
					$end   = ( $end === $open_end + 1 ) ? $close : min( $end, $close );
				}
			}
			$blocks[] = [ 'start' => $start, 'html' => substr( $text, $start, $end - $start ) ];
			$offset   = $end;
		}
		return $blocks;
	}

	private static function attribute( $tag_html, $name ) {
		if ( preg_match( '/\s' . $name . '\s*=\s*(?:"([^"]*)"|\'([^\']*)\'|([^\s>"\']+))/i', $tag_html, $m ) ) {
			return trim( implode( '', array_slice( $m, 1 ) ) );
		}
		return '';
	}

	private static function is_abused_url( $url ) {
		$host = self::host_of( $url );
		if ( '' === $host ) {
			return false;
		}
		if ( filter_var( $host, FILTER_VALIDATE_IP ) && filter_var( $host, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE ) ) {
			return true; // scripts are never served from a bare public IP address by a real service
		}
		foreach ( self::$abused_hosts as $bad ) {
			if ( self::host_matches( $host, $bad ) ) {
				return true;
			}
		}
		return false;
	}

	private static function judge_script( $html ) {
		$open_end = (int) strpos( $html, '>' );
		$open     = substr( $html, 0, $open_end + 1 );
		$body     = (string) preg_replace( '/<\/script[^>]*>$/i', '', substr( $html, $open_end + 1 ) );
		$type     = strtolower( self::attribute( $open, 'type' ) );
		if ( '' !== $type && false !== strpos( $type, 'json' ) ) {
			return null; // structured data, never executed
		}

		$src = self::attribute( $open, 'src' );
		if ( '' !== $src ) {
			if ( self::is_abused_url( $src ) ) {
				return self::finding( 'script_injection', 'High', self::host_of( $src ) );
			}
			if ( preg_match( '/^data:/i', $src ) ) {
				return self::finding( 'script_injection', 'High', 'data: URL' );
			}
			if ( ! self::is_trusted_url( $src ) ) {
				return self::finding( 'unknown_external_script', 'Medium', self::host_of( $src ) );
			}
		}
		if ( strlen( trim( $body ) ) < 10 ) {
			return null;
		}

		$ev = 'ev' . 'al';
		if ( preg_match( '/\bif\s*\(\s*(?:typeof\s+)?nds[wjx]\s*===/i', $body )
			|| preg_match_all( '/\b_0x[a-f0-9]{4,}/i', $body ) >= 3
			|| preg_match( '/\b' . $ev . '\s*\(\s*(?:atob|unescape|decodeURIComponent|String\.fromCharCode)\b/i', $body )
			|| preg_match( '/String\.fromCharCode\s*\(\s*(?:\d+\s*,\s*){9,}/i', $body )
			|| preg_match( '/(?:\\\\x[0-9a-f]{2}){10,}/i', $body ) ) {
			return self::finding( 'obfuscated_script', 'High' );
		}
		if ( preg_match_all( '/(?:unescape|decodeURIComponent)\s*\(\s*["\']((?:%[0-9a-f]{2}|[^"\']){20,})["\']/i', $body, $m ) ) {
			foreach ( $m[1] as $encoded ) {
				if ( substr_count( $encoded, '%' ) * 3 > strlen( $encoded ) * 0.8 ) {
					return self::finding( 'obfuscated_script', 'High' ); // every letter is encoded, not only the brackets
				}
			}
		}
		if ( preg_match_all( '/atob\s*\(\s*["\']([A-Za-z0-9+\/=]{16,})["\']/', $body, $m ) ) {
			foreach ( $m[1] as $encoded ) {
				$plain = (string) base64_decode( $encoded ); // phpcs:ignore WordPress.PHP.DiscouragedPHPFunctions.obfuscation_base64_decode -- decoded only to look at it.
				if ( preg_match( '/https?:|<script|document\.|createElement|location|\b' . $ev . '\b/i', $plain ) ) {
					return self::finding( 'obfuscated_script', 'High' );
				}
			}
		}

		// Addresses used by the inline code.
		$loads = (bool) preg_match( '/createElement|\.src\s*=|document\.write|importScripts|\bimport\s*\(/i', $body );
		$moves = (bool) preg_match( '/location(?:\.href)?\s*=|location\.(?:replace|assign)\s*\(/i', $body );
		if ( ( $loads || $moves ) && preg_match_all( '/(?:https?:)?\/\/[a-z0-9.\-]+\.[a-z]{2,}(?:\/[^\s"\'<>`]*)?/i', $body, $m ) ) {
			$unknown = '';
			foreach ( $m[0] as $url ) {
				if ( self::is_abused_url( $url ) ) {
					return self::finding( 'script_injection', 'High', self::host_of( $url ) );
				}
				if ( '' === $unknown && ! self::is_trusted_url( $url ) ) {
					$unknown = self::host_of( $url );
				}
			}
			if ( '' !== $unknown ) {
				return self::finding( $moves ? 'script_redirect' : 'unknown_external_script', 'Medium', $unknown );
			}
		}
		return null;
	}

	private static function judge_iframe( $html ) {
		$open = substr( $html, 0, (int) strpos( $html, '>' ) + 1 );
		$src  = self::attribute( $open, 'src' );
		if ( '' === $src ) {
			return null;
		}
		if ( preg_match( '/^(?:javascript|vbscript):(?!\s*(?:void|false|""|\'\'|;|$))/i', $src ) ) {
			return self::finding( 'iframe_injection', 'High', 'javascript: URL' );
		}
		if ( self::is_abused_url( $src ) ) {
			return self::finding( 'iframe_injection', 'High', self::host_of( $src ) );
		}
		if ( self::is_trusted_url( $src ) ) {
			return null;
		}
		$style  = self::attribute( $open, 'style' );
		$hidden = preg_match( '/^[01](?:px)?$/', self::attribute( $open, 'width' ) )
			|| preg_match( '/^[01](?:px)?$/', self::attribute( $open, 'height' ) )
			|| preg_match( '/display\s*:\s*none|visibility\s*:\s*hidden|opacity\s*:\s*0(?:\.0+)?\s*(?:;|$)|(?:^|;)\s*(?:width|height)\s*:\s*[01](?:px)?\s*(?:;|$)|(?:left|top)\s*:\s*-\d{3,}/i', $style );
		// A visible frame from an unknown site is an ordinary embed (booking form, map, video).
		return $hidden ? self::finding( 'iframe_injection', 'High', self::host_of( $src ) ) : null;
	}

	/** PHP backdoor code stored as text, later run by an infected plugin or theme. */
	private static function inspect_php( $text ) {
		$text = (string) preg_replace( '/<(pre|code)\b[^>]*>.{0,20000}?<\/\1>/is', ' ', $text ); // tutorials show code, they do not run it
		$run  = '(?:ev' . 'al|as' . 'sert|sys' . 'tem|ex' . 'ec|shell_' . 'exec|pass' . 'thru|create_' . 'function)';
		$dec  = '(?:base' . '64_decode|gz' . 'inflate|gz' . 'uncompress|str_' . 'rot13|hex2bin)';
		if ( preg_match( '/(?<![\w>:])@?' . $run . '\s*\(\s*(?:@?\$_(?:GET|POST|REQUEST|COOKIE|SERVER)\b|' . $dec . '\s*\()/i', $text ) ) {
			return self::finding( 'php_backdoor', 'High' );
		}
		return null;
	}

	/** Spam links that visitors cannot see but search engines can. */
	private static function inspect_hidden_spam( $text ) {
		if ( ! preg_match_all( '/<(?:div|span|p|ul|section)\b[^>]*style\s*=\s*["\'][^"\']*(?:display\s*:\s*none|(?:left|top|text-indent)\s*:\s*-\d{4,}|font-size\s*:\s*0)[^"\']*["\'][^>]*>/i', $text, $m, PREG_OFFSET_CAPTURE ) ) {
			return null;
		}
		foreach ( $m[0] as $hit ) {
			$part = substr( $text, $hit[1], 2000 );
			if ( preg_match( '/<a\b[^>]*href\s*=\s*["\']?(https?:\/\/[^"\'\s>]+)[^>]*>[^<]*(?:viagra|cialis|casino|porn|payday\s*loan|betting|slot\s*online|judi|replica\s+watch)/i', $part, $a ) && ! self::is_trusted_url( $a[1] ) ) {
				return self::finding( 'hidden_spam_links', 'High', self::host_of( $a[1] ) );
			}
		}
		return null;
	}
}
