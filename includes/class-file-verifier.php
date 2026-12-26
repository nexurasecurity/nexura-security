<?php
namespace Nexura_Security;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Proves that a file is harmless by reading its PHP tokens, never by trusting its name
 * or a comment inside it. Shared by the scanner, Reinfection Guard and the Pro cleaner,
 * so all of them agree on what is safe.
 */
class File_Verifier {

	/**
	 * Firewalls that legitimately run before WordPress through auto_prepend_file.
	 * Matched against the end of the path, inside the real plugins folder only.
	 */
	private static $firewall_entry_points = [
		'nexura-security/nexura-waf.php',
		'nexura-security-pro/nexura-waf.php',
		'nexura-security-premium/nexura-waf.php',
		'wordfence/waf/bootstrap.php',
		'all-in-one-wp-security-and-firewall/classes/firewall/wp-security-firewall.php',
	];

	/**
	 * True when a PHP file only returns fixed data (arrays, numbers, short texts) and cannot
	 * run anything, e.g. the Cloudflare IP list that this plugin stores in uploads.
	 *
	 * @param string $content File content.
	 * @return bool
	 */
	public static function is_data_only_php( $content ) {
		$content = (string) $content;
		if ( '' === $content || strlen( $content ) > 262144 || 0 !== strpos( $content, '<?php' ) ) {
			return false;
		}
		$ignored    = [ T_OPEN_TAG, T_WHITESPACE, T_COMMENT, T_DOC_COMMENT ];
		$allowed    = [ T_RETURN, T_ARRAY, T_LNUMBER, T_DNUMBER, T_DOUBLE_ARROW, T_CONSTANT_ENCAPSED_STRING, T_STRING ];
		$prev       = null;
		$has_return = false;
		foreach ( (array) @token_get_all( $content ) as $t ) { // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged
			if ( is_array( $t ) ) {
				if ( in_array( $t[0], $ignored, true ) ) {
					continue;
				}
				if ( ! in_array( $t[0], $allowed, true ) ) {
					return false;
				}
				if ( T_STRING === $t[0] && ! in_array( strtolower( $t[1] ), [ 'true', 'false', 'null' ], true ) ) {
					return false;
				}
				if ( T_CONSTANT_ENCAPSED_STRING === $t[0] && ( strlen( $t[1] ) > 256 || false !== strpos( $t[1], '<?' ) ) ) {
					return false;
				}
				$has_return = $has_return || T_RETURN === $t[0];
				$prev       = $t[0];
				continue;
			}
			// A bracket after anything but "array" could be a call such as 'system'( 'id' ).
			if ( '(' === $t && T_ARRAY !== $prev ) {
				return false;
			}
			if ( false === strpos( '()[],;-', $t ) ) {
				return false;
			}
			$prev = $t;
		}
		return $has_return;
	}

	/**
	 * True when a file does nothing except load a known firewall from the plugins folder
	 * (nexura-waf-bootstrap.php, wordfence-waf.php ...). One extra statement makes it fail.
	 *
	 * @param string $path Absolute path.
	 * @return bool
	 */
	public static function is_safe_firewall_loader( $path ) {
		if ( ! is_string( $path ) || '' === $path || ! @is_file( $path ) || ! @is_readable( $path ) || @filesize( $path ) > 4096 ) { // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged
			return false;
		}
		return self::is_firewall_loader_code( (string) file_get_contents( $path ), dirname( $path ) ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents
	}

	/**
	 * Token check behind is_safe_firewall_loader().
	 *
	 * @param string $content File content.
	 * @param string $dir     Folder of the file, the value of __DIR__.
	 * @return bool
	 */
	public static function is_firewall_loader_code( $content, $dir ) {
		$tokens = [];
		foreach ( (array) @token_get_all( (string) $content ) as $t ) { // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged
			if ( ! is_array( $t ) ) {
				$tokens[] = [ 0, $t ];
			} elseif ( T_INLINE_HTML === $t[0] ) {
				if ( '' !== trim( $t[1] ) ) {
					return false;
				}
			} elseif ( ! in_array( $t[0], [ T_OPEN_TAG, T_CLOSE_TAG, T_WHITESPACE, T_COMMENT, T_DOC_COMMENT ], true ) ) {
				$tokens[] = [ $t[0], $t[1] ];
			}
		}

		$includes  = [ T_INCLUDE, T_INCLUDE_ONCE, T_REQUIRE, T_REQUIRE_ONCE ];
		$allowed   = array_merge( $includes, [ T_IF, T_STRING, T_DIR, T_CONSTANT_ENCAPSED_STRING, T_BOOLEAN_AND, T_VARIABLE ] );
		$functions = [ 'file_exists', 'is_readable', 'define', 'defined' ];
		$found     = 0;
		$count     = count( $tokens );
		for ( $i = 0; $i < $count; $i++ ) {
			list( $id, $text ) = $tokens[ $i ];
			$prev = $i > 0 ? $tokens[ $i - 1 ] : [ 0, '' ];
			if ( 0 === $id ) {
				if ( false === strpos( '(){}[];,.!=', $text ) ) {
					return false;
				}
				// Only named, harmless functions may be called. 'system'( 'id' ) and $x( ... ) fail here.
				if ( '(' === $text ) {
					$ok = in_array( $prev[0], array_merge( $includes, [ T_IF, T_BOOLEAN_AND ] ), true )
						|| ( T_STRING === $prev[0] && in_array( strtolower( $prev[1] ), $functions, true ) )
						|| ( 0 === $prev[0] && in_array( $prev[1], [ '(', '!' ], true ) );
					if ( ! $ok ) {
						return false;
					}
				}
				continue;
			}
			if ( ! in_array( $id, $allowed, true ) ) {
				return false;
			}
			if ( T_STRING === $id && ! in_array( strtolower( $text ), $functions, true ) ) {
				return false;
			}
			if ( T_VARIABLE === $id && '$GLOBALS' !== $text ) {
				return false;
			}
			if ( in_array( $id, $includes, true ) ) {
				$target = '';
				for ( $i++; $i < $count && ';' !== $tokens[ $i ][1]; $i++ ) {
					list( $tid, $ttext ) = $tokens[ $i ];
					if ( T_DIR === $tid ) {
						$target .= $dir;
					} elseif ( T_CONSTANT_ENCAPSED_STRING === $tid ) {
						$value = self::literal_value( $ttext );
						if ( null === $value ) {
							return false;
						}
						$target .= $value;
					} elseif ( 0 !== $tid || ! in_array( $ttext, [ '(', ')', '.' ], true ) ) {
						return false;
					}
				}
				if ( ! self::is_firewall_entry_point( $target ) ) {
					return false;
				}
				$found++;
			}
		}
		return $found > 0;
	}

	/**
	 * Every auto_prepend_file / auto_append_file target of a server config file.
	 *
	 * @param string $content Config content.
	 * @return string[] Targets. An unreadable directive is returned as "?".
	 */
	public static function get_prepend_targets( $content ) {
		$content = (string) $content;
		$targets = [];
		// Apache joins lines that end with a backslash, .user.ini does not: look at both readings.
		$variants = array_unique( [ $content, (string) preg_replace( '/\\\\\r?\n/', ' ', $content ) ] );
		foreach ( $variants as $text ) {
			foreach ( preg_split( '/\r\n|\r|\n/', $text ) as $line ) {
				$target = self::prepend_target_of_line( $line );
				if ( null !== $target ) {
					$targets[] = $target;
				}
			}
		}
		return array_values( array_unique( $targets ) );
	}

	/**
	 * Targets that are not a verified firewall loader.
	 *
	 * @param string $content Config content.
	 * @return string[]
	 */
	public static function get_unsafe_prepend_targets( $content ) {
		return array_values( array_filter( self::get_prepend_targets( $content ), function ( $target ) {
			return ! self::is_safe_prepend_target( $target );
		} ) );
	}

	/**
	 * Removes only the unverified prepend lines. A verified firewall line stays.
	 *
	 * @param string $content Config content.
	 * @return string
	 */
	public static function strip_unsafe_prepends( $content ) {
		$lines = preg_split( '/(?<=\n)/', (string) $content );
		$out   = '';
		foreach ( $lines as $line ) {
			$target = self::prepend_target_of_line( rtrim( $line, "\r\n" ) );
			if ( null === $target || self::is_safe_prepend_target( $target ) ) {
				$out .= $line;
			}
		}
		return $out;
	}

	/**
	 * True for an inactive copy of .htaccess / .user.ini that another plugin left beside the
	 * original (".htaccess_backup"). The server never reads it and it must not hold PHP.
	 *
	 * @param string $filename Base name.
	 * @param string $content  File content.
	 * @return bool
	 */
	public static function is_config_backup( $filename, $content ) {
		if ( ! preg_match( '/^\.(?:htaccess|user\.ini)[._\-][a-z0-9._\-]+$/i', $filename ) ) {
			return false;
		}
		if ( preg_match( '/\.(?:php\d?|phtml|pht|phar|phps|inc|cgi|pl|py|sh)(?:\.|$)/i', $filename ) ) {
			return false;
		}
		return false === strpos( (string) $content, '<?' ) && false === stripos( (string) $content, '<script' );
	}

	/**
	 * @param string $line One config line.
	 * @return string|null Target, "?" when it cannot be read safely, null when there is none.
	 */
	private static function prepend_target_of_line( $line ) {
		if ( ! preg_match( '/^\s*[#;]/', $line ) && preg_match( '/auto_(?:prepend|append)_file(.*)$/i', $line, $m ) ) {
			if ( preg_match( '/^["\'\]]?[\s=]+(?:"([^"]*)"|\'([^\']*)\'|([^\s"\'#;]+))\s*(?:[#;].*)?$/', $m[1], $t ) ) {
				$value = '';
				foreach ( array_slice( $t, 1 ) as $part ) {
					$value .= $part;
				}
				return trim( $value );
			}
			return preg_match( '/^[\s=\]]*(?:""|\'\')?\s*$/', $m[1] ) ? '' : '?';
		}
		return null;
	}

	/**
	 * @param string $target Directive value.
	 * @return bool
	 */
	private static function is_safe_prepend_target( $target ) {
		if ( '' === $target || 'none' === strtolower( $target ) ) {
			return true; // switches the feature off
		}
		return self::is_firewall_entry_point( $target ) || self::is_safe_firewall_loader( $target );
	}

	/**
	 * @param string $path Path that gets loaded.
	 * @return bool
	 */
	private static function is_firewall_entry_point( $path ) {
		$path = preg_replace( '#/+#', '/', wp_normalize_path( (string) $path ) );
		if ( false !== strpos( $path, '..' ) || false !== strpos( $path, "\0" ) ) {
			return false;
		}
		$roots = [ WP_PLUGIN_DIR ];
		$real  = realpath( WP_PLUGIN_DIR );
		if ( $real ) {
			$roots[] = $real;
		}
		if ( defined( 'NEXURA_PLUGIN_DIR' ) ) {
			$roots[] = dirname( untrailingslashit( NEXURA_PLUGIN_DIR ) );
		}
		foreach ( array_unique( $roots ) as $root ) {
			$root = trailingslashit( preg_replace( '#/+#', '/', wp_normalize_path( $root ) ) );
			foreach ( self::$firewall_entry_points as $entry ) {
				if ( $path === $root . $entry || ( '\\' === DIRECTORY_SEPARATOR && 0 === strcasecmp( $path, $root . $entry ) ) ) {
					return true;
				}
			}
		}
		return false;
	}

	/**
	 * Value of a quoted PHP string, null when it holds escapes this class does not resolve.
	 *
	 * @param string $literal Token text including the quotes.
	 * @return string|null
	 */
	private static function literal_value( $literal ) {
		$inner = substr( $literal, 1, -1 );
		if ( "'" === $literal[0] ) {
			return strtr( $inner, [ '\\\\' => '\\', "\\'" => "'" ] );
		}
		return false === strpos( $inner, '\\' ) ? $inner : null;
	}
}
