<?php
if ( ! defined( 'ABSPATH' ) ) { exit; }

/**
 * File-integrity baseline: hashes of plugin/theme PHP files plus
 * wp-config.php and .htaccess. Built in chunks, refreshed automatically
 * after plugin/theme/core updates so expected changes do not alert.
 */
class SiteShield_Integrity {
	const BASELINE = 'siteshield_file_baseline';
	const CHANGES  = 'siteshield_file_changes';
	const HISTORY  = 'siteshield_file_history';
	const MAX_FILES = 6000;

	public static function init() {
		add_action( 'siteshield_integrity_chunk', array( __CLASS__, 'build_chunk' ) );
		add_action( 'upgrader_process_complete', array( __CLASS__, 'on_update' ) );
		add_action( 'activated_plugin', array( __CLASS__, 'on_update' ) );
		add_action( 'deactivated_plugin', array( __CLASS__, 'on_update' ) );
		add_action( 'switch_theme', array( __CLASS__, 'on_update' ) );
	}

	public static function on_update() {
		// Expected change: rebuild baseline in background, note why.
		SiteShield_Log::add( 'system', 'info', 'Plugin/theme/core update detected — file-integrity baseline will refresh automatically.' );
		self::start_build( 'update' );
	}

	/** Relative paths of files covered by the baseline. */
	public static function file_list() {
		$files = array();
		foreach ( array( 'wp-config.php', '.htaccess' ) as $f ) {
			if ( file_exists( ABSPATH . $f ) ) { $files[] = $f; }
		}
		foreach ( array( WP_PLUGIN_DIR, get_theme_root() ) as $base ) {
			if ( ! is_dir( $base ) ) { continue; }
			$it = new RecursiveIteratorIterator(
				new RecursiveDirectoryIterator( $base, FilesystemIterator::SKIP_DOTS )
			);
			foreach ( $it as $f ) {
				if ( ! $f->isFile() ) { continue; }
				$path = $f->getPathname();
				// Skip our own plugin (it changes when SiteShield updates).
				if ( false !== strpos( $path, DIRECTORY_SEPARATOR . 'siteshield' . DIRECTORY_SEPARATOR ) ) { continue; }
				if ( preg_match( '/\.(php|phtml)$/i', $path ) && $f->getSize() < 2097152 ) {
					$files[] = str_replace( ABSPATH, '', $path );
					if ( count( $files ) >= self::MAX_FILES ) { break 2; }
				}
			}
		}
		sort( $files );
		return $files;
	}

	public static function start_build( $source = 'manual' ) {
		update_option( 'siteshield_baseline_state', array(
			'started' => time(), 'source' => $source, 'offset' => 0, 'hashes' => array(),
		), false );
		self::build_chunk();
	}

	public static function build_chunk() {
		$state = get_option( 'siteshield_baseline_state' );
		if ( ! is_array( $state ) ) { return; }
		$files = get_transient( 'ss_baseline_files' );
		if ( false === $files ) {
			$files = self::file_list();
			set_transient( 'ss_baseline_files', $files, 1800 );
		}
		$deadline = microtime( true ) + 8;
		$i = (int) $state['offset'];
		while ( $i < count( $files ) && microtime( true ) < $deadline ) {
			$rel = $files[ $i ]; $i++;
			$path = ABSPATH . $rel;
			if ( file_exists( $path ) ) {
				$state['hashes'][ $rel ] = substr( hash_file( 'sha256', $path ), 0, 16 );
			}
		}
		$state['offset'] = $i;
		if ( $i >= count( $files ) ) {
			update_option( self::BASELINE, array(
				'built' => time(), 'source' => $state['source'], 'hashes' => $state['hashes'],
			), false );
			delete_option( 'siteshield_baseline_state' );
			delete_transient( 'ss_baseline_files' );
			update_option( self::CHANGES, array(), false );
			SiteShield_Log::add( 'system', 'info', 'File-integrity baseline built: ' . count( $state['hashes'] ) . ' files (' . $state['source'] . ').' );
		} else {
			update_option( 'siteshield_baseline_state', $state, false );
			if ( ! wp_next_scheduled( 'siteshield_integrity_chunk' ) ) {
				wp_schedule_single_event( time() + 20, 'siteshield_integrity_chunk' );
			}
		}
	}

	public static function baseline() {
		$b = get_option( self::BASELINE );
		return is_array( $b ) && ! empty( $b['hashes'] ) ? $b : null;
	}

	/** Compare current files to baseline. Returns change list. */
	public static function check( $alert = true ) {
		$b = self::baseline();
		if ( ! $b ) { return null; } // Not checked yet.
		$changes = array();
		$current = array();
		foreach ( self::file_list() as $rel ) {
			$path = ABSPATH . $rel;
			if ( file_exists( $path ) ) { $current[ $rel ] = substr( hash_file( 'sha256', $path ), 0, 16 ); }
		}
		foreach ( $current as $rel => $hash ) {
			if ( ! isset( $b['hashes'][ $rel ] ) ) {
				$changes[] = array( 'file' => $rel, 'type' => 'new', 'before' => '', 'after' => $hash );
			} elseif ( $b['hashes'][ $rel ] !== $hash ) {
				$changes[] = array( 'file' => $rel, 'type' => 'modified', 'before' => $b['hashes'][ $rel ], 'after' => $hash );
			}
		}
		foreach ( $b['hashes'] as $rel => $hash ) {
			if ( ! isset( $current[ $rel ] ) ) {
				$changes[] = array( 'file' => $rel, 'type' => 'deleted', 'before' => $hash, 'after' => '' );
			}
		}
		update_option( self::CHANGES, $changes, false );
		delete_transient( 'ss_badges' ); if ( class_exists( 'SiteShield_Score' ) ) { SiteShield_Score::invalidate(); }
		if ( $changes ) {
			$history = (array) get_option( self::HISTORY, array() );
			array_unshift( $history, array( 'ts' => time(), 'count' => count( $changes ), 'sample' => array_slice( array_column( $changes, 'file' ), 0, 5 ) ) );
			update_option( self::HISTORY, array_slice( $history, 0, 20 ), false );
			if ( $alert ) {
				SiteShield_Alerts::notify(
					'File changes detected (' . count( $changes ) . ')',
					"Changed files:\n- " . implode( "\n- ", array_slice( array_map( static function ( $c ) { return $c['type'] . ': ' . $c['file']; }, $changes ), 0, 10 ) )
					. "\n\nIf you just updated a plugin/theme, approve the new baseline in SiteShield → File Integrity. Otherwise investigate."
				);
			}
		}
		return $changes;
	}

	public static function changes() {
		return (array) get_option( self::CHANGES, array() );
	}
}
