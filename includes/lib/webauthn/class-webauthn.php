<?php
/**
 * Minimal WebAuthn (FIDO2 / passkey) server-side verifier.
 *
 * Written for Nexura Security. GPLv2 or later.
 *
 * Supports "none" attestation (the default for passkeys) and the ES256, RS256 and
 * EdDSA (Ed25519) signature algorithms. It has no dependencies beyond PHP's OpenSSL
 * extension (ES256 / RS256) and sodium (EdDSA; WordPress bundles sodium_compat).
 *
 * @package Nexura_Security
 */

namespace Nexura_Security\WebAuthn;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Exception thrown when a WebAuthn response fails verification.
 */
class Verification_Exception extends \Exception {}

/**
 * Small CBOR (RFC 8949) decoder: enough for attestation objects and COSE keys.
 */
class CBOR {

	/**
	 * Decodes one CBOR item starting at $offset; $offset is moved past it.
	 *
	 * @param string $data   Binary CBOR data.
	 * @param int    $offset Read position, updated by reference.
	 * @param int    $depth  Nesting depth guard.
	 * @return mixed
	 * @throws Verification_Exception On malformed or unsupported data.
	 */
	public static function decode( $data, &$offset = 0, $depth = 0 ) {
		if ( $depth > 16 ) {
			throw new Verification_Exception( 'CBOR nesting too deep.' );
		}
		$first  = self::read_byte( $data, $offset );
		$major  = $first >> 5;
		$info   = $first & 0x1f;

		if ( 7 === $major ) {
			switch ( $info ) {
				case 20:
					return false;
				case 21:
					return true;
				case 22:
				case 23:
					return null;
				case 25: // Half float: not needed, skip value.
					self::read_bytes( $data, $offset, 2 );
					return 0.0;
				case 26:
					$v = unpack( 'G', self::read_bytes( $data, $offset, 4 ) );
					return $v[1];
				case 27:
					$v = unpack( 'E', self::read_bytes( $data, $offset, 8 ) );
					return $v[1];
			}
			throw new Verification_Exception( 'Unsupported CBOR simple value.' );
		}

		if ( 31 === $info ) {
			throw new Verification_Exception( 'Indefinite-length CBOR is not supported.' );
		}
		$length = self::read_length( $data, $offset, $info );

		switch ( $major ) {
			case 0:
				return $length;
			case 1:
				return -1 - $length;
			case 2:
				return new Byte_String( self::read_bytes( $data, $offset, $length ) );
			case 3:
				return self::read_bytes( $data, $offset, $length );
			case 4:
				$list = array();
				for ( $i = 0; $i < $length; $i++ ) {
					$list[] = self::decode( $data, $offset, $depth + 1 );
				}
				return $list;
			case 5:
				$map = array();
				for ( $i = 0; $i < $length; $i++ ) {
					$key = self::decode( $data, $offset, $depth + 1 );
					if ( ! is_int( $key ) && ! is_string( $key ) ) {
						throw new Verification_Exception( 'Unsupported CBOR map key.' );
					}
					$map[ $key ] = self::decode( $data, $offset, $depth + 1 );
				}
				return $map;
			case 6: // Tag: return the tagged value.
				return self::decode( $data, $offset, $depth + 1 );
		}
		throw new Verification_Exception( 'Unsupported CBOR type.' );
	}

	/**
	 * Reads the argument (length / value) of a CBOR item.
	 */
	private static function read_length( $data, &$offset, $info ) {
		if ( $info < 24 ) {
			return $info;
		}
		switch ( $info ) {
			case 24:
				return self::read_byte( $data, $offset );
			case 25:
				$v = unpack( 'n', self::read_bytes( $data, $offset, 2 ) );
				return $v[1];
			case 26:
				$v = unpack( 'N', self::read_bytes( $data, $offset, 4 ) );
				return $v[1];
			case 27:
				$v = unpack( 'J', self::read_bytes( $data, $offset, 8 ) );
				if ( $v[1] < 0 || $v[1] > 0x7fffffff ) {
					throw new Verification_Exception( 'CBOR value too large.' );
				}
				return $v[1];
		}
		throw new Verification_Exception( 'Malformed CBOR length.' );
	}

	private static function read_byte( $data, &$offset ) {
		return ord( self::read_bytes( $data, $offset, 1 ) );
	}

	private static function read_bytes( $data, &$offset, $length ) {
		if ( $length < 0 || $offset + $length > strlen( $data ) ) {
			throw new Verification_Exception( 'Truncated CBOR data.' );
		}
		$out     = (string) substr( $data, $offset, $length );
		$offset += $length;
		return $out;
	}
}

/**
 * Wraps a CBOR byte string so it can be told apart from a text string.
 */
class Byte_String {

	/**
	 * Raw bytes.
	 *
	 * @var string
	 */
	public $bytes;

	public function __construct( $bytes ) {
		$this->bytes = $bytes;
	}
}

/**
 * Parsed authenticator data (WebAuthn §6.1).
 */
class Authenticator_Data {

	const FLAG_UP = 0x01;
	const FLAG_UV = 0x04;
	const FLAG_AT = 0x40;
	const FLAG_ED = 0x80;

	public $raw;
	public $rp_id_hash;
	public $flags;
	public $sign_count;
	public $credential_id = '';
	public $public_key    = null; // Decoded COSE key array.
	public $public_key_raw = '';  // COSE key bytes.

	/**
	 * Parses authenticator data bytes.
	 *
	 * @param string $raw Binary authenticator data.
	 * @throws Verification_Exception On malformed data.
	 */
	public function __construct( $raw ) {
		if ( strlen( $raw ) < 37 ) {
			throw new Verification_Exception( 'Authenticator data too short.' );
		}
		$this->raw        = $raw;
		$this->rp_id_hash = substr( $raw, 0, 32 );
		$this->flags      = ord( $raw[32] );
		$count            = unpack( 'N', substr( $raw, 33, 4 ) );
		$this->sign_count = $count[1];

		if ( $this->flags & self::FLAG_AT ) {
			if ( strlen( $raw ) < 55 ) {
				throw new Verification_Exception( 'Attested credential data too short.' );
			}
			$len = unpack( 'n', substr( $raw, 53, 2 ) );
			$len = $len[1];
			if ( $len < 16 || $len > 1023 || strlen( $raw ) < 55 + $len ) {
				throw new Verification_Exception( 'Invalid credential ID length.' );
			}
			$this->credential_id = substr( $raw, 55, $len );
			$offset              = 55 + $len;
			$start               = $offset;
			$key                 = CBOR::decode( $raw, $offset );
			if ( ! is_array( $key ) ) {
				throw new Verification_Exception( 'Invalid credential public key.' );
			}
			$this->public_key     = $key;
			$this->public_key_raw = substr( $raw, $start, $offset - $start );
		}
	}

	public function user_present() {
		return (bool) ( $this->flags & self::FLAG_UP );
	}

	public function user_verified() {
		return (bool) ( $this->flags & self::FLAG_UV );
	}
}

/**
 * Converts COSE public keys to a form PHP can verify signatures with.
 */
class COSE_Key {

	const ALG_ES256 = -7;
	const ALG_EDDSA = -8;
	const ALG_RS256 = -257;

	/**
	 * Returns the COSE algorithm of a decoded key, after checking it is supported
	 * and well formed.
	 *
	 * @param array $key Decoded COSE key.
	 * @return int
	 * @throws Verification_Exception When the key is unsupported or malformed.
	 */
	public static function validate( $key ) {
		$kty = isset( $key[1] ) ? $key[1] : null;
		$alg = isset( $key[3] ) ? $key[3] : null;

		if ( self::ALG_ES256 === $alg && 2 === $kty ) {
			$x = self::bytes( $key, -2 );
			$y = self::bytes( $key, -3 );
			if ( 1 !== ( isset( $key[-1] ) ? $key[-1] : null ) || 32 !== strlen( $x ) || 32 !== strlen( $y ) ) {
				throw new Verification_Exception( 'Invalid P-256 key.' );
			}
			return $alg;
		}
		if ( self::ALG_RS256 === $alg && 3 === $kty ) {
			$n = self::bytes( $key, -1 );
			$e = self::bytes( $key, -2 );
			if ( strlen( $n ) < 256 || '' === $e ) {
				throw new Verification_Exception( 'RSA key too small.' );
			}
			return $alg;
		}
		if ( self::ALG_EDDSA === $alg && 1 === $kty ) {
			$x = self::bytes( $key, -2 );
			if ( 6 !== ( isset( $key[-1] ) ? $key[-1] : null ) || 32 !== strlen( $x ) ) {
				throw new Verification_Exception( 'Invalid Ed25519 key.' );
			}
			return $alg;
		}
		throw new Verification_Exception( 'Unsupported key algorithm.' );
	}

	/**
	 * Verifies a signature with a decoded COSE key.
	 *
	 * @param array  $key       Decoded COSE key.
	 * @param string $data      Signed data.
	 * @param string $signature Signature bytes.
	 * @return bool
	 */
	public static function verify( $key, $data, $signature ) {
		$alg = self::validate( $key );

		if ( self::ALG_EDDSA === $alg ) {
			if ( ! function_exists( 'sodium_crypto_sign_verify_detached' ) || 64 !== strlen( $signature ) ) {
				return false;
			}
			try {
				return sodium_crypto_sign_verify_detached( $signature, $data, self::bytes( $key, -2 ) );
			} catch ( \Throwable $e ) {
				return false;
			}
		}

		if ( ! function_exists( 'openssl_verify' ) ) {
			return false;
		}
		$pem = self::to_pem( $key, $alg );
		$pub = openssl_pkey_get_public( $pem );
		if ( false === $pub ) {
			return false;
		}
		return 1 === openssl_verify( $data, $signature, $pub, OPENSSL_ALGO_SHA256 );
	}

	/**
	 * Builds a PEM SubjectPublicKeyInfo for an ES256 or RS256 key.
	 */
	private static function to_pem( $key, $alg ) {
		if ( self::ALG_ES256 === $alg ) {
			// SEQUENCE { SEQUENCE { id-ecPublicKey, prime256v1 }, BIT STRING 04||x||y }.
			$der = hex2bin( '3059301306072a8648ce3d020106082a8648ce3d030107034200' ) . "\x04" . self::bytes( $key, -2 ) . self::bytes( $key, -3 );
		} else {
			$rsa = self::der( 0x30, self::der_int( self::bytes( $key, -1 ) ) . self::der_int( self::bytes( $key, -2 ) ) );
			$der = self::der( 0x30, hex2bin( '300d06092a864886f70d0101010500' ) . self::der( 0x03, "\x00" . $rsa ) );
		}
		return "-----BEGIN PUBLIC KEY-----\n" . chunk_split( base64_encode( $der ), 64, "\n" ) . "-----END PUBLIC KEY-----\n"; // phpcs:ignore WordPress.PHP.DiscouragedPHPFunctions.obfuscation_base64_encode -- PEM encoding of a public key.
	}

	private static function der_int( $bytes ) {
		$bytes = ltrim( $bytes, "\x00" );
		if ( '' === $bytes || ord( $bytes[0] ) > 0x7f ) {
			$bytes = "\x00" . $bytes;
		}
		return self::der( 0x02, $bytes );
	}

	private static function der( $tag, $value ) {
		$len = strlen( $value );
		if ( $len < 0x80 ) {
			$enc = chr( $len );
		} else {
			$bin = ltrim( pack( 'N', $len ), "\x00" );
			$enc = chr( 0x80 | strlen( $bin ) ) . $bin;
		}
		return chr( $tag ) . $enc . $value;
	}

	private static function bytes( $key, $label ) {
		return ( isset( $key[ $label ] ) && $key[ $label ] instanceof Byte_String ) ? $key[ $label ]->bytes : '';
	}
}

/**
 * Verifies WebAuthn registration (create) and authentication (get) responses.
 */
class Verifier {

	/**
	 * Relying party ID (a registrable domain, e.g. example.com).
	 *
	 * @var string
	 */
	private $rp_id;

	/**
	 * Origins the browser may report, e.g. https://example.com.
	 *
	 * @var string[]
	 */
	private $origins;

	public function __construct( $rp_id, array $origins ) {
		$this->rp_id   = $rp_id;
		$this->origins = array_values( array_unique( array_map( 'strtolower', $origins ) ) );
	}

	/**
	 * Base64url encode without padding.
	 */
	public static function b64u_encode( $bin ) {
		return rtrim( strtr( base64_encode( $bin ), '+/', '-_' ), '=' ); // phpcs:ignore WordPress.PHP.DiscouragedPHPFunctions.obfuscation_base64_encode -- WebAuthn wire format.
	}

	/**
	 * Base64url decode; returns false on invalid input.
	 */
	public static function b64u_decode( $str ) {
		if ( ! is_string( $str ) || ! preg_match( '/^[A-Za-z0-9_-]*$/', $str ) ) {
			return false;
		}
		$pad = strlen( $str ) % 4;
		if ( 1 === $pad ) {
			return false;
		}
		if ( $pad ) {
			$str .= str_repeat( '=', 4 - $pad );
		}
		return base64_decode( strtr( $str, '-_', '+/' ), true ); // phpcs:ignore WordPress.PHP.DiscouragedPHPFunctions.obfuscation_base64_decode -- WebAuthn wire format.
	}

	/**
	 * Verifies a registration response.
	 *
	 * @param string $client_data_json Raw clientDataJSON bytes.
	 * @param string $attestation_obj  Raw attestationObject bytes.
	 * @param string $challenge        Expected challenge (raw bytes).
	 * @param bool   $require_uv       Whether user verification is required.
	 * @return array { credential_id, public_key (COSE bytes), alg, sign_count, uv }
	 * @throws Verification_Exception When verification fails.
	 */
	public function verify_registration( $client_data_json, $attestation_obj, $challenge, $require_uv = true ) {
		$this->check_client_data( $client_data_json, 'webauthn.create', $challenge );

		$offset = 0;
		$att    = CBOR::decode( $attestation_obj, $offset );
		if ( ! is_array( $att ) || ! isset( $att['authData'] ) || ! $att['authData'] instanceof Byte_String || ! isset( $att['fmt'] ) || ! is_string( $att['fmt'] ) ) {
			throw new Verification_Exception( 'Invalid attestation object.' );
		}

		$auth = new Authenticator_Data( $att['authData']->bytes );
		$this->check_auth_data( $auth, $require_uv );
		if ( '' === $auth->credential_id || null === $auth->public_key ) {
			throw new Verification_Exception( 'No credential in the response.' );
		}
		$alg = COSE_Key::validate( $auth->public_key );

		// We ask for attestation "none": the key's make and model are not checked,
		// which is what passkey providers (iCloud, Google, Windows Hello) expect.
		return array(
			'credential_id' => $auth->credential_id,
			'public_key'    => $auth->public_key_raw,
			'alg'           => $alg,
			'sign_count'    => $auth->sign_count,
			'uv'            => $auth->user_verified(),
		);
	}

	/**
	 * Verifies an authentication (assertion) response.
	 *
	 * @param string $client_data_json   Raw clientDataJSON bytes.
	 * @param string $authenticator_data Raw authenticatorData bytes.
	 * @param string $signature          Signature bytes.
	 * @param string $public_key_cose    Stored COSE public key bytes.
	 * @param int    $stored_sign_count  Stored signature counter.
	 * @param string $challenge          Expected challenge (raw bytes).
	 * @param bool   $require_uv         Whether user verification is required.
	 * @return int New signature counter.
	 * @throws Verification_Exception When verification fails.
	 */
	public function verify_assertion( $client_data_json, $authenticator_data, $signature, $public_key_cose, $stored_sign_count, $challenge, $require_uv = true ) {
		$this->check_client_data( $client_data_json, 'webauthn.get', $challenge );

		$auth = new Authenticator_Data( $authenticator_data );
		$this->check_auth_data( $auth, $require_uv );

		$offset = 0;
		$key    = CBOR::decode( $public_key_cose, $offset );
		if ( ! is_array( $key ) ) {
			throw new Verification_Exception( 'Stored key is damaged.' );
		}
		$signed = $authenticator_data . hash( 'sha256', $client_data_json, true );
		if ( ! COSE_Key::verify( $key, $signed, $signature ) ) {
			throw new Verification_Exception( 'Invalid signature.' );
		}

		// Counter: synced passkeys always send 0. If either side is non-zero, it must
		// go up; otherwise the authenticator may have been cloned.
		$new = (int) $auth->sign_count;
		$old = (int) $stored_sign_count;
		if ( ( 0 !== $new || 0 !== $old ) && $new <= $old ) {
			throw new Verification_Exception( 'Signature counter did not increase (possible cloned authenticator).' );
		}
		return $new;
	}

	/**
	 * Checks clientDataJSON: type, challenge and origin.
	 */
	private function check_client_data( $json, $type, $challenge ) {
		$client = json_decode( $json, true );
		if ( ! is_array( $client ) || ! isset( $client['type'], $client['challenge'], $client['origin'] ) ) {
			throw new Verification_Exception( 'Invalid client data.' );
		}
		if ( $type !== $client['type'] ) {
			throw new Verification_Exception( 'Wrong client data type.' );
		}
		$got = self::b64u_decode( $client['challenge'] );
		if ( false === $got || '' === $challenge || ! hash_equals( $challenge, $got ) ) {
			throw new Verification_Exception( 'Challenge mismatch.' );
		}
		if ( ! in_array( strtolower( (string) $client['origin'] ), $this->origins, true ) ) {
			throw new Verification_Exception( 'Origin mismatch.' );
		}
		if ( ! empty( $client['crossOrigin'] ) ) {
			throw new Verification_Exception( 'Cross-origin requests are not allowed.' );
		}
	}

	/**
	 * Checks the RP ID hash and the user presence / verification flags.
	 */
	private function check_auth_data( Authenticator_Data $auth, $require_uv ) {
		if ( ! hash_equals( hash( 'sha256', $this->rp_id, true ), $auth->rp_id_hash ) ) {
			throw new Verification_Exception( 'RP ID mismatch.' );
		}
		if ( ! $auth->user_present() ) {
			throw new Verification_Exception( 'User presence flag not set.' );
		}
		if ( $require_uv && ! $auth->user_verified() ) {
			throw new Verification_Exception( 'User verification flag not set.' );
		}
	}
}
