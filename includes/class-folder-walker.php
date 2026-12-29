<?php
namespace Nexura_Security;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Class Folder_Walker
 *
 * Goes through folders file by file and can stop and continue at any point, so long jobs
 * fit into the short time limits of shared hosting.
 */
class Folder_Walker {

	/**
	 * Creates the start position for a list of folders and single files.
	 *
	 * @param string[] $paths Folders or files.
	 * @return array Position to pass to run().
	 */
	public static function start( array $paths ) {
		$paths = array_map( 'untrailingslashit', array_map( 'wp_normalize_path', array_filter( $paths, 'is_string' ) ) );
		return [
			'todo' => array_values( array_unique( array_filter( $paths ) ) ),
			'dir'  => '',
			'last' => '',
		];
	}

	/**
	 * Continues from a position until everything is done or the time is up.
	 *
	 * @param array    $position Position, updated in place.
	 * @param callable $callback Called with each file path (forward slashes).
	 * @param float    $deadline Timestamp (microtime) at which to stop.
	 * @return bool True when every file was visited.
	 */
	public static function run( array &$position, callable $callback, $deadline ) {
		while ( '' !== $position['dir'] || $position['todo'] ) {
			if ( '' === $position['dir'] ) {
				$next = array_pop( $position['todo'] );
				if ( is_file( $next ) ) {
					call_user_func( $callback, $next );
					if ( microtime( true ) >= $deadline ) {
						return '' === $position['dir'] && ! $position['todo'];
					}
					continue;
				}
				if ( ! is_dir( $next ) || ! is_readable( $next ) ) {
					continue;
				}
				$position['dir']  = $next;
				$position['last'] = '';
			}

			$dir     = $position['dir'];
			$entries = @scandir( $dir ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- unreadable folders are skipped
			$entries = is_array( $entries ) ? array_map( 'strval', $entries ) : [];
			sort( $entries, SORT_STRING );

			foreach ( $entries as $entry ) {
				if ( '.' === $entry || '..' === $entry || strcmp( $entry, $position['last'] ) <= 0 ) {
					continue; // already visited in an earlier step
				}
				$path             = $dir . '/' . $entry;
				$position['last'] = $entry;
				if ( is_dir( $path ) ) {
					if ( ! is_link( $path ) ) { // never follow links (loops, folders outside the site)
						$position['todo'][] = $path;
					}
					continue;
				}
				if ( is_file( $path ) ) {
					call_user_func( $callback, $path );
					if ( microtime( true ) >= $deadline ) {
						return false;
					}
				}
			}
			$position['dir'] = '';
		}
		return true;
	}

	/**
	 * Seconds of work that are safe in one background request.
	 *
	 * @return float
	 */
	public static function safe_seconds() {
		$limit = (int) ini_get( 'max_execution_time' );
		return $limit > 0 ? (float) max( 5, min( 20, $limit / 2 ) ) : 20.0;
	}
}
