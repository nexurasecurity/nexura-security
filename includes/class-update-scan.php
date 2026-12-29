<?php
namespace Nexura_Security;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Class Update_Scan
 *
 * Scans a plugin or theme right after it was installed or updated. Other scan results stay
 * untouched. The file integrity baseline is refreshed for the same folder, so a normal
 * update is not reported as an unauthorized change.
 */
class Update_Scan {

	const HOOK   = 'NEXURA_scan_updated_files';
	const OPTION = 'NEXURA_update_scan_job';
	const LIST   = 'NEXURA_update_scan_waiting';
	const LAST   = 'NEXURA_last_update_scan';

	/**
	 * Registers the hooks. Runs in every context, because updates also come from WP-CLI,
	 * the REST API and automatic background updates.
	 */
	public function init() {
		add_action( 'upgrader_process_complete', [ $this, 'after_upgrade' ], 20, 2 );
		add_action( 'deleted_plugin', [ $this, 'after_plugin_deleted' ], 10, 2 );
		add_action( 'deleted_theme', [ $this, 'after_theme_deleted' ], 10, 2 );
		add_action( self::HOOK, [ $this, 'run' ] );
	}

	/**
	 * Collects the folders that WordPress just changed.
	 *
	 * @param object $upgrader Upgrader instance.
	 * @param array  $options  What was updated.
	 */
	public function after_upgrade( $upgrader, $options ) {
		$options = is_array( $options ) ? $options : [];
		$action  = isset( $options['action'] ) ? $options['action'] : '';
		$type    = isset( $options['type'] ) ? $options['type'] : '';
		if ( ! in_array( $action, [ 'update', 'install' ], true ) ) {
			return;
		}

		$paths = [];
		if ( 'plugin' === $type ) {
			$files = isset( $options['plugins'] ) ? (array) $options['plugins'] : [];
			if ( ! empty( $options['plugin'] ) ) {
				$files[] = $options['plugin'];
			}
			foreach ( $files as $file ) {
				$paths[] = self::plugin_path( $file );
			}
		} elseif ( 'theme' === $type ) {
			$themes = isset( $options['themes'] ) ? (array) $options['themes'] : [];
			if ( ! empty( $options['theme'] ) ) {
				$themes[] = $options['theme'];
			}
			foreach ( $themes as $theme ) {
				$paths[] = self::theme_path( $theme );
			}
		} elseif ( 'core' === $type ) {
			$paths = array_merge( [ ABSPATH . 'wp-admin', ABSPATH . WPINC ], glob( ABSPATH . '*.php' ) ?: [] );
		}

		if ( ! array_filter( $paths ) && in_array( $type, [ 'plugin', 'theme' ], true ) && is_object( $upgrader ) && ! empty( $upgrader->result['destination'] ) ) {
			$paths[] = $upgrader->result['destination']; // a new install only tells where it was unpacked
		}
		self::queue( $paths );
	}

	/**
	 * @param string $file    Plugin file.
	 * @param bool   $deleted Whether it was deleted.
	 */
	public function after_plugin_deleted( $file, $deleted ) {
		if ( $deleted ) {
			self::queue( [ self::plugin_path( $file ) ] );
		}
	}

	/**
	 * @param string $theme   Theme folder.
	 * @param bool   $deleted Whether it was deleted.
	 */
	public function after_theme_deleted( $theme, $deleted ) {
		if ( $deleted ) {
			self::queue( [ self::theme_path( $theme ) ] );
		}
	}

	private static function plugin_path( $file ) {
		$file = is_string( $file ) ? ltrim( wp_normalize_path( $file ), '/' ) : '';
		if ( '' === $file || false !== strpos( $file, '..' ) ) {
			return '';
		}
		$dir = dirname( $file );
		return WP_PLUGIN_DIR . '/' . ( '.' === $dir ? $file : strtok( $file, '/' ) );
	}

	private static function theme_path( $theme ) {
		$theme = is_string( $theme ) ? trim( wp_normalize_path( $theme ), '/' ) : '';
		if ( '' === $theme || false !== strpos( $theme, '..' ) ) {
			return '';
		}
		return get_theme_root( $theme ) . '/' . $theme;
	}

	/**
	 * Adds folders to the job and starts it in the background.
	 *
	 * @param string[] $paths Folders or files.
	 */
	public static function queue( array $paths ) {
		$roots = array_map( 'untrailingslashit', array_map( 'wp_normalize_path', [ WP_PLUGIN_DIR, get_theme_root(), WP_CONTENT_DIR, ABSPATH ] ) );
		$clean = [];
		foreach ( $paths as $path ) {
			$path = is_string( $path ) ? untrailingslashit( wp_normalize_path( $path ) ) : '';
			if ( '' !== $path && ! in_array( $path, $roots, true ) ) { // never a whole container folder
				$clean[] = $path;
			}
		}
		if ( ! $clean ) {
			return;
		}
		update_option( self::LIST, array_values( array_unique( array_merge( self::waiting(), $clean ) ) ), false );
		$next = wp_next_scheduled( self::HOOK );
		if ( ! $next || $next > time() + 10 * MINUTE_IN_SECONDS ) {
			wp_clear_scheduled_hook( self::HOOK );
			wp_schedule_single_event( time() + 5, self::HOOK );
		}
	}

	/**
	 * Folders that still have to be scanned. Read fresh, because an update can add folders
	 * while the job is running.
	 *
	 * @return string[]
	 */
	private static function waiting() {
		wp_cache_delete( self::LIST, 'options' );
		$list = get_option( self::LIST, [] );
		return is_array( $list ) ? array_values( array_filter( $list, 'is_string' ) ) : [];
	}

	private static function load() {
		$job = get_option( self::OPTION, [] );
		return array_merge(
			[
				'path'    => '',
				'walk'    => [],
				'files'   => 0,
				'tries'   => 0,
				'names'   => [],
				'total'   => 0,
				'threats' => [],
				'later'   => [],
				'retry'   => 0,
			],
			is_array( $job ) ? $job : []
		);
	}

	private static function save( array $job ) {
		update_option( self::OPTION, $job, false );
	}

	/**
	 * Works on the job for a few seconds and schedules the next step if needed.
	 */
	public function run() {
		$job = self::load();
		if ( '' === $job['path'] && ! $job['names'] && ! self::waiting() ) {
			delete_option( self::OPTION );
			return;
		}

		// If PHP dies on a broken file, this event starts the job again.
		wp_clear_scheduled_hook( self::HOOK );
		wp_schedule_single_event( time() + 5 * MINUTE_IN_SECONDS, self::HOOK );
		$job['tries']++;
		if ( $job['tries'] > 3 ) { // the same place failed three times: leave it to the daily scan
			$job['path']  = '';
			$job['tries'] = 1;
		}
		self::save( $job );

		$scanner  = new Scanner();
		$fim      = new File_Integrity();
		$deadline = microtime( true ) + Folder_Walker::safe_seconds();

		while ( microtime( true ) < $deadline ) {
			if ( '' === $job['path'] ) {
				$waiting = self::waiting();
				if ( ! $waiting ) {
					break;
				}
				$job['path'] = array_shift( $waiting );
				update_option( self::LIST, $waiting, false );
				$job['walk'] = Folder_Walker::start( [ $job['path'] ] );
				$job['files'] = 0;
				$fim->open_refresh( $job['path'] );
			}

			$hashes = [];
			$own    = Scanner::is_own_folder( $job['path'] );
			$done   = Folder_Walker::run(
				$job['walk'],
				function ( $file ) use ( $scanner, &$job, &$hashes, $own ) {
					$job['files']++;
					if ( File_Integrity::is_watched( $file ) ) {
						$hashes[ $file ] = hash_file( 'sha256', $file );
					}
					if ( ! $own ) {
						$threats = $scanner->rescan_file( $file );
						if ( $threats && ! $job['retry'] && $scanner->is_official_list_pending( $file ) ) {
							$job['later'][] = $file; // cannot be compared yet: check again before raising an alarm
						} else {
							$job['threats'] = array_merge( $job['threats'], $threats );
						}
					}
				},
				$deadline
			);
			$fim->add_refresh( $job['path'], $hashes );

			if ( $done ) {
				$fim->close_refresh( $job['path'] );
				if ( $job['files'] > 0 ) {
					$job['names'][] = basename( $job['path'] );
				}
				$job['total'] += $job['files'];
				$job['path']   = '';
			}
			$job['tries']   = 0;
			$job['threats'] = array_slice( $job['threats'], 0, 50 );
			self::save( $job );
		}

		wp_clear_scheduled_hook( self::HOOK );
		if ( '' !== $job['path'] || self::waiting() ) {
			wp_schedule_single_event( time(), self::HOOK );
			return;
		}
		$this->finish( $job );
	}

	private function finish( array $job ) {
		delete_option( self::OPTION );
		delete_option( self::LIST );
		if ( $job['later'] ) {
			global $wpdb;
			foreach ( $job['later'] as $file ) {
				// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
				$wpdb->delete( $wpdb->prefix . 'NEXURA_scan_results', [ 'file_path' => sanitize_text_field( $file ) ], [ '%s' ] );
			}
			self::save( [ 'retry' => 1 ] );
			update_option( self::LIST, array_slice( $job['later'], 0, 200 ), false );
			wp_schedule_single_event( time() + 65 * MINUTE_IN_SECONDS, self::HOOK );
		}
		Scanner::auto_heal_scan_results(); // files that the update removed
		Scanner::refresh_issue_count();
		if ( ! $job['names'] ) {
			return; // something was only deleted
		}
		update_option(
			self::LAST,
			[
				'time'    => time(),
				'names'   => array_slice( array_values( array_unique( $job['names'] ) ), 0, 20 ),
				'files'   => (int) $job['total'],
				'threats' => count( $job['threats'] ),
			],
			false
		);

		if ( $job['threats'] ) {
			$lines = [];
			foreach ( array_slice( $job['threats'], 0, 10 ) as $threat ) {
				$lines[] = '- ' . $threat;
			}
			Alert_System::send_alert(
				'Threat found after an update',
				sprintf(
					"Nexura Security checked %s after it was installed or updated and found dangerous code in:\n\n%s\n\nPlease review it: %s",
					implode( ', ', array_slice( $job['names'], 0, 10 ) ),
					implode( "\n", $lines ),
					admin_url( 'admin.php?page=nexura-issues-detected' )
				),
				'critical'
			);
		}
	}
}
