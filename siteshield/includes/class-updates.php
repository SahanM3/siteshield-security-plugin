<?php
if ( ! defined( 'ABSPATH' ) ) { exit; }

/**
 * Vulnerability awareness without embedding any API key.
 * Our server (later) syncs the Wordfence Intelligence feed with a
 * server-side key, distils a slim index, and publishes it; this plugin
 * downloads that index from the configured URL and matches locally.
 * Attribution: vulnerability data © Defiant, Inc. (Wordfence Intelligence),
 * CVE data via MITRE. Backup source: WPVulnerability (CC0).
 */
class SiteShield_Updates {
	const INDEX_OPTION = 'siteshield_vuln_index';

	public static function init() {
		add_action( 'siteshield_abandoned_check', array( __CLASS__, 'abandoned_refresh' ) );
		foreach ( array( 'activated_plugin', 'deactivated_plugin', 'switch_theme', 'upgrader_process_complete' ) as $h ) {
			add_action( $h, array( __CLASS__, 'invalidate_caches' ) );
		}
		add_filter( 'auto_update_core', array( __CLASS__, 'auto_core' ), 10, 2 );
		add_filter( 'auto_update_plugin', array( __CLASS__, 'auto_plugin' ) );
		add_filter( 'auto_update_theme', array( __CLASS__, 'auto_theme' ) );
	}
	public static function auto_core( $update, $item ) {
		$mode = SiteShield_Settings::get( 'auto_update_core', 'minor' );
		if ( 'off' === $mode ) { return false; }
		if ( 'all' === $mode ) { return true; }
		return $update; // minor: WordPress default behaviour.
	}
	public static function auto_plugin( $update ) { return SiteShield_Settings::get( 'auto_update_plugins' ) ? true : $update; }
	public static function auto_theme( $update ) { return SiteShield_Settings::get( 'auto_update_themes' ) ? true : $update; }

	public static function invalidate_caches() {
		delete_transient( 'ss_inventory' ); delete_transient( 'ss_vuln_hits' ); delete_transient( 'ss_badges' );
		if ( class_exists( 'SiteShield_Score' ) ) { SiteShield_Score::invalidate(); }
	}
	public static function inventory() {
		$cached = get_transient( 'ss_inventory' );
		if ( is_array( $cached ) ) { return $cached; }
		if ( ! function_exists( 'get_plugins' ) ) { require_once ABSPATH . 'wp-admin/includes/plugin.php'; }
		global $wp_version;
		$items = array( array( 'type' => 'core', 'slug' => 'wordpress', 'name' => 'WordPress core', 'version' => $wp_version ) );
		foreach ( get_plugins() as $file => $data ) {
			$items[] = array( 'type' => 'plugin', 'slug' => dirname( $file ) === '.' ? basename( $file, '.php' ) : dirname( $file ),
				'name' => $data['Name'], 'version' => $data['Version'], 'active' => is_plugin_active( $file ), 'file' => $file );
		}
		foreach ( wp_get_themes() as $slug => $theme ) {
			$items[] = array( 'type' => 'theme', 'slug' => $slug, 'name' => $theme->get( 'Name' ), 'version' => $theme->get( 'Version' ) );
		}
		set_transient( 'ss_inventory', $items, 6 * HOUR_IN_SECONDS );
		return $items;
	}

	public static function outdated() {
		$out = array();
		$core = get_site_transient( 'update_core' );
		if ( $core && ! empty( $core->updates ) ) {
			foreach ( $core->updates as $u ) { if ( 'upgrade' === $u->response ) { $out[] = array( 'name' => 'WordPress core', 'current' => $GLOBALS['wp_version'], 'new' => $u->version ); } }
		}
		$plugins = get_site_transient( 'update_plugins' );
		if ( $plugins && ! empty( $plugins->response ) ) {
			foreach ( $plugins->response as $file => $u ) { $out[] = array( 'name' => $file, 'current' => $plugins->checked[ $file ] ?? '', 'new' => $u->new_version ); }
		}
		$themes = get_site_transient( 'update_themes' );
		if ( $themes && ! empty( $themes->response ) ) {
			foreach ( $themes->response as $slug => $u ) { $out[] = array( 'name' => $slug . ' (theme)', 'current' => $themes->checked[ $slug ] ?? '', 'new' => $u['new_version'] ); }
		}
		return $out;
	}

	/** Last-updated dates: NEVER remote on a tab load (0.2.2 perf).
	 * Returns cached list, or null = not checked yet + schedules cron. */
	public static function abandoned() {
		$cached = get_transient( 'ss_abandoned' );
		if ( false !== $cached ) { return $cached; }
		if ( ! wp_next_scheduled( 'siteshield_abandoned_check' ) ) {
			wp_schedule_single_event( time() + 30, 'siteshield_abandoned_check' );
		}
		return null;
	}
	public static function abandoned_refresh() {
		if ( ! function_exists( 'plugins_api' ) ) { require_once ABSPATH . 'wp-admin/includes/plugin-install.php'; }
		$out = array();
		foreach ( self::inventory() as $item ) {
			if ( 'plugin' !== $item['type'] ) { continue; }
			$info = plugins_api( 'plugin_information', array( 'slug' => $item['slug'], 'fields' => array( 'last_updated' => true ) ) );
			if ( is_wp_error( $info ) || empty( $info->last_updated ) ) { continue; }
			$ts = strtotime( $info->last_updated );
			if ( $ts && $ts < time() - 2 * YEAR_IN_SECONDS ) {
				$out[] = array( 'name' => $item['name'], 'last_updated' => gmdate( 'Y-m-d', $ts ) );
			}
		}
		set_transient( 'ss_abandoned', $out, WEEK_IN_SECONDS );
		return $out;
	}

	public static function index() {
		$idx = get_option( self::INDEX_OPTION );
		if ( is_array( $idx ) && isset( $idx['records'] ) ) { return $idx; }
		$file = SITESHIELD_DIR . 'data/vuln-index.json';
		if ( file_exists( $file ) ) {
			$data = json_decode( (string) file_get_contents( $file ), true );
			if ( is_array( $data ) ) { return $data; }
		}
		return array( 'generated' => 0, 'source' => 'none', 'records' => array() );
	}
	public static function sync_index() {
		$url = SiteShield_Settings::get( 'vuln_index_url' );
		if ( ! $url ) { return new WP_Error( 'ss_idx', 'No vulnerability index URL configured. Point it at your SiteShield index server (see test guide).' ); }
		$r = wp_remote_get( $url, array( 'timeout' => 20 ) );
		if ( is_wp_error( $r ) ) { return $r; }
		$data = json_decode( wp_remote_retrieve_body( $r ), true );
		if ( ! is_array( $data ) || ! isset( $data['records'] ) || ! is_array( $data['records'] ) ) {
			return new WP_Error( 'ss_idx', 'Index response was not in the expected format.' );
		}
		$before = array();
		foreach ( self::vulnerabilities() as $v ) { $before[] = ( $v['slug'] ?? '' ) . '|' . ( $v['cve'] ?? $v['title'] ?? '' ); }
		$data['synced'] = time();
		update_option( self::INDEX_OPTION, $data, false );
		delete_transient( 'ss_vuln_hits' ); delete_transient( 'ss_badges' );
		$after = self::vulnerabilities();
		$new = array();
		foreach ( $after as $v ) {
			$k = ( $v['slug'] ?? '' ) . '|' . ( $v['cve'] ?? $v['title'] ?? '' );
			if ( ! in_array( $k, $before, true ) ) { $new[] = $v; }
		}
		$history = (array) get_option( 'siteshield_vuln_history', array() );
		array_unshift( $history, array( 'synced' => time(), 'records' => count( $data['records'] ), 'matches' => count( $after ), 'new' => count( $new ) ) );
		update_option( 'siteshield_vuln_history', array_slice( $history, 0, 20 ), false );
		if ( $new ) {
			$lines = array();
			foreach ( $new as $v ) { $lines[] = '- ' . ( $v['installed_name'] ?? $v['slug'] ) . ' ' . ( $v['installed_version'] ?? '' ) . ': ' . ( $v['title'] ?? 'Known vulnerability' ) . ( ! empty( $v['fixed_in'] ) ? ' (fixed in ' . $v['fixed_in'] . ')' : ' (no fix yet)' ); }
			SiteShield_Alerts::notify( 'New known vulnerability affecting your site', implode( "\n", $lines ) . "\n\nUpdate the affected item as soon as a fixed version exists." );
		}
		SiteShield_Log::add( 'system', 'info', 'Vulnerability index synced: ' . count( $data['records'] ) . ' records.' );
		return count( $data['records'] );
	}
	public static function maybe_sync_index() {
		if ( SiteShield_Settings::get( 'vuln_index_url' ) ) { self::sync_index(); }
	}

	public static function version_in_range( $version, $from, $to, $from_incl = true, $to_incl = false ) {
		if ( $from ) {
			$c = version_compare( $version, $from );
			if ( $c < 0 || ( 0 === $c && ! $from_incl ) ) { return false; }
		}
		if ( $to ) {
			$c = version_compare( $version, $to );
			if ( $c > 0 || ( 0 === $c && ! $to_incl ) ) { return false; }
		}
		return true;
	}

	public static function vulnerabilities() {
		$idx = self::index();
		if ( empty( $idx['records'] ) ) { return array(); } // not connected: no inventory scan
		$cached = get_transient( 'ss_vuln_hits' );
		if ( is_array( $cached ) ) { return $cached; }
		$hits = array();
		foreach ( self::inventory() as $item ) {
			foreach ( (array) $idx['records'] as $rec ) {
				if ( ( $rec['type'] ?? '' ) !== $item['type'] || ( $rec['slug'] ?? '' ) !== $item['slug'] ) { continue; }
				$ranges = $rec['ranges'] ?? array( array( 'from' => $rec['from'] ?? null, 'to' => $rec['to'] ?? null ) );
				foreach ( $ranges as $range ) {
					if ( self::version_in_range( $item['version'], $range['from'] ?? null, $range['to'] ?? null, $range['from_inclusive'] ?? true, $range['to_inclusive'] ?? false ) ) {
						$hits[] = array_merge( $rec, array( 'installed_name' => $item['name'], 'installed_version' => $item['version'] ) );
						break;
					}
				}
			}
		}
		set_transient( 'ss_vuln_hits', $hits, HOUR_IN_SECONDS );
		return $hits;
	}
}
