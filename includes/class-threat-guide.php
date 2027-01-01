<?php
namespace Nexura_Security;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Class Threat_Guide
 *
 * Explains a scan result in plain words: why it was reported and what the owner can do now.
 * It only reads the stored row, so results saved by older versions are explained as well.
 */
class Threat_Guide {

	/**
	 * Adds the texts "why" and "todo" to every row of a results page.
	 *
	 * @param array $items Rows of the scan results table.
	 * @return array
	 */
	public static function add_to( $items ) {
		$notes = (array) get_option( 'NEXURA_ai_notes', [] );
		foreach ( (array) $items as $i => $item ) {
			$pattern = isset( $item['pattern'] ) ? (string) $item['pattern'] : '';
			$path    = isset( $item['file_path'] ) ? (string) $item['file_path'] : '';
			$risk    = isset( $item['risk_score'] ) ? (string) $item['risk_score'] : '';

			$items[ $i ]['why']  = self::why( $pattern );
			if ( ! empty( $notes[ md5( $path ) ] ) && 'Cleaned' !== $risk ) {
				/* translators: %s: short reason given by the AI */
				$items[ $i ]['ai'] = sprintf( __( 'Checked by AI: %s', 'nexura-security' ), $notes[ md5( $path ) ] );
			}
			$items[ $i ]['todo'] = 'Cleaned' === $risk ? [] : self::todo( $pattern, $path, $risk );
		}
		return $items;
	}

	/**
	 * Why the scanner reported this item.
	 *
	 * @param string $pattern Stored rule name.
	 * @return string
	 */
	public static function why( $pattern ) {
		$name  = strtolower( preg_replace( '/^Regex Match: /i', '', $pattern ) );
		$rules = [
			// Database
			'/^injected code in /'      => __( 'Code that loads content from another website, or hides itself, was found in your database.', 'nexura-security' ),
			'/^script to review in /'   => __( 'A script was found in your database. It can be a normal chat, statistics or advertising code, so please check whether you added it.', 'nexura-security' ),
			'/^ghost admin /'           => __( 'Administrator rights are saved for an account that does not exist in the user list. It can be a leftover of a deleted user or a trick of an attacker.', 'nexura-security' ),
			'/^suspicious admin email/' => __( 'The email address of an administrator looks unusual. Attackers often use throw-away addresses.', 'nexura-security' ),
			'/^malicious redirect in /' => __( 'The address of your website in the database points to a suspicious place, which can send your visitors to another website.', 'nexura-security' ),
			'/^database trigger/'       => __( 'The database runs its own command when data changes. WordPress does not use such triggers, but a few plugins do.', 'nexura-security' ),
			'/^database log inside/'    => __( 'The database writes a log file inside your website. Attackers use this to place code there.', 'nexura-security' ),
			// Place of the file
			'/^unrecognized_root_folder/' => __( 'This folder with PHP files is next to WordPress but does not belong to it. It can be your own app.', 'nexura-security' ),
			'/^rogue_root_item/'          => __( 'This file is in the main folder of your website but does not belong to WordPress. It can be your own file.', 'nexura-security' ),
			'/^root_malicious_script/'    => __( 'This type of script does not belong in the main folder of a WordPress site. Attackers use such files to control the server.', 'nexura-security' ),
			'/^suspicious_upload_ext/'    => __( 'The uploads folder is meant for pictures and documents, but this file can run code.', 'nexura-security' ),
			'/^php_hidden_in_image|^fake_image/' => __( 'This picture contains hidden PHP code. A real picture never does.', 'nexura-security' ),
			'/^unscannable_file/'         => __( 'This file is too large or broken, so it could not be scanned. This does not mean that it is dangerous.', 'nexura-security' ),
			'/^html_defacement|^php_defacement/' => __( 'This file contains a message that attackers leave on hacked websites.', 'nexura-security' ),
			// Server settings
			'/^config_auto_prepend/'          => __( 'A server setting runs another PHP file before every page. Firewalls do this too, but this file could not be recognized as one.', 'nexura-security' ),
			'/^config_php_handler_on_images/' => __( 'A server setting lets pictures or text files run as PHP. Attackers use this to hide their code.', 'nexura-security' ),
			'/^config_conditional_redirect/'  => __( 'A server setting sends visitors from search engines or phones to another website.', 'nexura-security' ),
			// Confirmed by others
			'/^virustotal/'            => __( 'Several antivirus programs at VirusTotal report this file as malware.', 'nexura-security' ),
			'/^threat_intel_ioc/'      => __( 'This file matches a list of known malware.', 'nexura-security' ),
			'/^community_learned/'     => __( 'This code was found on other hacked websites.', 'nexura-security' ),
			'/^ai_machine_learning/'   => __( 'The AI check rates this code as suspicious. It can be wrong, so please check the file.', 'nexura-security' ),
			// Code
			'/wp_vcd|ghost_(?:sig|malware|threat)|b374k|r57|c99|_wso|filesman|phpspider|webshell|godzilla|balada|ndsw|country_injection/' => __( 'This code matches a known malware family.', 'nexura-security' ),
			'/^js_/' => __( 'This JavaScript hides what it does or loads code from an unknown place. It can redirect your visitors or steal their data.', 'nexura-security' ),
			'/admin_creation|user_creation/' => __( 'This code creates an administrator account with a fixed name, so an attacker can come back at any time.', 'nexura-security' ),
			'/(?:auth|key)_(?:key_)?backdoor|reverse_auth|action_loader/' => __( 'This code opens a hidden entrance that lets an attacker in without your password.', 'nexura-security' ),
			'/_post|_request|superglobal|php_input|user_input|tainted|hidden_post/' => __( 'This code runs commands that a visitor sends to your website. This is how attackers control a hacked site.', 'nexura-security' ),
			'/file_put_contents|fwrite|dropper|upload/' => __( 'This code can place new files on your website. Attackers use it to bring their malware back.', 'nexura-security' ),
			'/obfuscat|entropy|gzinflate|rot13|base64|encrypted|^php_hex|^php_chr/' => __( 'The code is scrambled so that nobody can read it. Malware does this, but some paid plugins protect their code in the same way.', 'nexura-security' ),
			'/^dangerous_function_call|shell|system|passthru|popen/' => __( 'This code can run commands on your server. Only a few plugins, such as backup tools, need this.', 'nexura-security' ),
			'/^' . 'ev' . 'al_|^dynamic_variable|variable_function|create_function|preg_replace|assert|callback|globals_function|include|yara_direct|backtick/' => __( 'This code runs other code that is put together only while the page loads. Malware does this to hide, and some plugins do it for good reasons.', 'nexura-security' ),
		];
		foreach ( $rules as $regex => $text ) {
			if ( preg_match( $regex, $name ) ) {
				return $text;
			}
		}
		return __( 'This code looks like code that is used in malware.', 'nexura-security' );
	}

	/**
	 * What the owner can do now, as short steps.
	 *
	 * @param string $pattern Stored rule name.
	 * @param string $path    Stored path.
	 * @param string $risk    Stored risk.
	 * @return string[]
	 */
	public static function todo( $pattern, $path, $risk ) {
		$steps  = 0 === strpos( $path, 'db_scan:' ) || preg_match( '/^(?:Ghost Admin|Suspicious Admin|Malicious Redirect|Database )/', $pattern )
			? self::database_steps( $pattern )
			: self::file_steps( $pattern, $path );
		$is_pro = function_exists( 'nexura_is_pro' ) && nexura_is_pro();

		if ( $is_pro && in_array( $risk, [ 'High', 'Critical' ], true ) && 'unrecognized_root_folder' !== $pattern ) {
			array_unshift( $steps, __( 'Quick way: press "Clean". A backup copy is saved first. Or do it yourself:', 'nexura-security' ) );
		}
		$steps[] = __( 'Are you sure that it is safe? Then press "Whitelist", and it will not be reported again.', 'nexura-security' );
		return $steps;
	}

	/**
	 * Steps for a database item.
	 *
	 * @param string $pattern Stored rule name.
	 * @return string[]
	 */
	private static function database_steps( $pattern ) {
		if ( preg_match( '/ in Post ID (\d+)/', $pattern, $m ) ) {
			/* translators: %s: post ID */
			return [ sprintf( __( 'Open the post or page with ID %s in the editor, switch to the code editor and remove the code that you did not add.', 'nexura-security' ), $m[1] ) ];
		}
		if ( preg_match( '/ in Option: (.+)$/', $pattern, $m ) ) {
			/* translators: %s: name of a WordPress option */
			return [ sprintf( __( 'The code is in the setting "%s". Look in your widgets and in the "header and footer code" fields of your theme and plugins, and remove what you did not add.', 'nexura-security' ), $m[1] ) ];
		}
		if ( 0 === strpos( $pattern, 'Suspicious Admin' ) ) {
			return [ __( 'Open Users > Administrators. Delete the account if nobody in your team knows it, then change the passwords of all other administrators.', 'nexura-security' ) ];
		}
		return [ __( 'Save a backup of the database, then ask your developer or hosting company to check this item.', 'nexura-security' ) ];
	}

	/**
	 * Steps for a file. They depend on what the file belongs to.
	 *
	 * @param string $pattern Stored rule name.
	 * @param string $path    Stored path.
	 * @return string[]
	 */
	private static function file_steps( $pattern, $path ) {
		$path    = wp_normalize_path( $path );
		$name    = basename( $path );
		$inside  = function ( $dir ) use ( $path ) {
			$dir = trailingslashit( wp_normalize_path( $dir ) );
			return 0 === strpos( $path, $dir ) ? substr( $path, strlen( $dir ) ) : '';
		};
		$uploads = wp_upload_dir( null, false );
		$backup  = __( 'Save a backup of your website first.', 'nexura-security' );

		if ( in_array( strtolower( $name ), [ '.htaccess', '.user.ini', 'php.ini', 'wp-config.php' ], true ) ) {
			/* translators: %s: file name */
			return [ $backup, sprintf( __( 'Your website needs %s, so do not delete it. Open it with FTP or the file manager of your hosting and remove only the lines that you or your plugins did not add.', 'nexura-security' ), $name ) ];
		}
		if ( 'unrecognized_root_folder' === $pattern || 'unscannable_file' === $pattern ) {
			return [ __( 'Do you know it? If not, ask your developer or hosting company before you delete anything.', 'nexura-security' ) ];
		}

		$rel = $inside( $uploads['basedir'] );
		if ( '' !== $rel ) {
			return [ __( 'Do you know this file? If not, save a copy on your computer and delete the file with FTP or the file manager of your hosting. Your pictures are not affected.', 'nexura-security' ) ];
		}
		if ( '' !== $inside( WPMU_PLUGIN_DIR ) ) {
			return [ $backup, __( 'This file is in the "mu-plugins" folder and runs on every page. Ask your developer or hosting company whether they put it there. If not, delete it.', 'nexura-security' ) ];
		}
		$rel = $inside( WP_PLUGIN_DIR );
		if ( false !== strpos( $rel, '/' ) ) {
			return [
				$backup,
				/* translators: %s: folder name of a plugin */
				sprintf( __( 'The file is in the plugin folder "%s". Download this plugin again from where you got it, then use Plugins > Add New > Upload Plugin and choose to replace the current one. Your settings stay.', 'nexura-security' ), strtok( $rel, '/' ) ),
				__( 'Still reported after that? Then the file does not belong to the plugin, or the plugin itself is unsafe. Ask its author, and never use "nulled" copies of paid plugins.', 'nexura-security' ),
			];
		}
		$rel = $inside( get_theme_root() );
		if ( false !== strpos( $rel, '/' ) ) {
			return [
				$backup,
				/* translators: %s: folder name of a theme */
				sprintf( __( 'The file is in the theme folder "%s". Upload a fresh copy of the theme under Appearance > Themes. Changes made directly in the theme files get lost, so ask your developer first if there are any.', 'nexura-security' ), strtok( $rel, '/' ) ),
			];
		}
		$rel = $inside( ABSPATH );
		if ( preg_match( '#^(?:wp-admin|wp-includes)/|^(?:index|xmlrpc|wp-[a-z-]+)\.php$#', $rel ) ) {
			return [
				$backup,
				__( 'Open Dashboard > Updates and press "Re-install version". This replaces the WordPress files. Your content and settings stay.', 'nexura-security' ),
				__( 'Still reported after that? Then the file does not belong to WordPress. Delete it with FTP or the file manager of your hosting.', 'nexura-security' ),
			];
		}
		return [ $backup, __( 'Do you know this file? If not, ask your developer or hosting company, or delete it with FTP or the file manager of your hosting.', 'nexura-security' ) ];
	}
}
