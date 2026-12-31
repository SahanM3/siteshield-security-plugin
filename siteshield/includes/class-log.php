<?php
if ( ! defined( 'ABSPATH' ) ) { exit; }

class SiteShield_Log {
	public static function table() { global $wpdb; return $wpdb->prefix . 'siteshield_log'; }

	public static function create_table() {
		global $wpdb;
		require_once ABSPATH . 'wp-admin/includes/upgrade.php';
		$table = self::table();
		$charset = $wpdb->get_charset_collate();
		dbDelta( "CREATE TABLE $table (
			id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
			ts INT UNSIGNED NOT NULL,
			type VARCHAR(40) NOT NULL,
			severity VARCHAR(10) NOT NULL DEFAULT 'info',
			ip VARCHAR(45) NOT NULL DEFAULT '',
			country VARCHAR(2) NOT NULL DEFAULT '',
			user_id BIGINT UNSIGNED NOT NULL DEFAULT 0,
			message TEXT NOT NULL,
			PRIMARY KEY (id),
			KEY ts (ts),
			KEY type_ts (type, ts)
		) $charset;" );
	}

	public static function add( $type, $severity, $message, $ip = null, $country = null ) {
		global $wpdb;
		$wpdb->insert( self::table(), array(
			'ts' => time(), 'type' => substr( sanitize_key( $type ), 0, 40 ),
			'severity' => in_array( $severity, array( 'info', 'warn', 'alert' ), true ) ? $severity : 'info',
			'ip' => $ip !== null ? $ip : SiteShield_Util::ip(),
			'country' => $country !== null ? $country : SiteShield_Util::country(),
			'user_id' => get_current_user_id(),
			'message' => sanitize_text_field( $message ),
		) );
	}

	public static function recent( $limit = 20, $type = '' ) {
		global $wpdb; $t = self::table();
		if ( $type ) {
			return $wpdb->get_results( $wpdb->prepare( "SELECT * FROM $t WHERE type=%s ORDER BY id DESC LIMIT %d", $type, $limit ) );
		}
		return $wpdb->get_results( $wpdb->prepare( "SELECT * FROM $t ORDER BY id DESC LIMIT %d", $limit ) );
	}
	public static function count_since( $types, $since ) {
		$key = 'ss_cnt_' . md5( implode( ',', $types ) . '|' . (int) ( $since / 300 ) );
		$cached = get_transient( $key );
		if ( false !== $cached ) { return (int) $cached; }
		global $wpdb; $t = self::table();
		$in = implode( ',', array_fill( 0, count( $types ), '%s' ) );
		$args = array_merge( $types, array( $since ) );
		$n = (int) $wpdb->get_var( $wpdb->prepare( "SELECT COUNT(*) FROM $t WHERE type IN ($in) AND ts>=%d", $args ) );
		set_transient( $key, $n, 30 );
		return $n;
	}
	public static function origins( $since, $limit = 6 ) {
		global $wpdb; $t = self::table();
		return $wpdb->get_results( $wpdb->prepare(
			"SELECT country, ip, COUNT(*) c FROM $t WHERE ts>=%d AND type IN ('firewall','login','bot','country') GROUP BY country, ip ORDER BY c DESC LIMIT %d",
			$since, $limit ) );
	}
	public static function prune() {
		global $wpdb; $t = self::table();
		$days = max( 7, (int) SiteShield_Settings::get( 'log_retention_days', 90 ) );
		$wpdb->query( $wpdb->prepare( "DELETE FROM $t WHERE ts < %d", time() - $days * DAY_IN_SECONDS ) );
	}
	/** Searchable log: text, type, severity. Prepared SQL only. */
	public static function search( $q = '', $type = '', $severity = '', $limit = 100, $offset = 0 ) {
		global $wpdb; $t = self::table();
		$where = array( '1=1' ); $args = array();
		if ( '' !== $q ) { $where[] = 'message LIKE %s'; $args[] = '%' . $wpdb->esc_like( $q ) . '%'; }
		if ( '' !== $type ) { $where[] = 'type=%s'; $args[] = $type; }
		if ( '' !== $severity ) { $where[] = 'severity=%s'; $args[] = $severity; }
		$sql = "SELECT * FROM $t WHERE " . implode( ' AND ', $where ) . ' ORDER BY id DESC LIMIT %d OFFSET %d';
		$args[] = max( 1, (int) $limit ); $args[] = max( 0, (int) $offset );
		return $wpdb->get_results( $wpdb->prepare( $sql, $args ) ); // phpcs:ignore -- prepared above.
	}
	public static function search_count( $q = '', $type = '', $severity = '' ) {
		global $wpdb; $t = self::table();
		$where = array( '1=1' ); $args = array();
		if ( '' !== $q ) { $where[] = 'message LIKE %s'; $args[] = '%' . $wpdb->esc_like( $q ) . '%'; }
		if ( '' !== $type ) { $where[] = 'type=%s'; $args[] = $type; }
		if ( '' !== $severity ) { $where[] = 'severity=%s'; $args[] = $severity; }
		$sql = "SELECT COUNT(*) FROM $t WHERE " . implode( ' AND ', $where );
		return (int) ( $args ? $wpdb->get_var( $wpdb->prepare( $sql, $args ) ) : $wpdb->get_var( $sql ) ); // phpcs:ignore
	}
	/** Per-day counts for the activity graph (aggregated, no row-per-request). */
	public static function daily_counts( $days = 14 ) {
		$cached = get_transient( 'ss_daily_' . $days );
		if ( is_array( $cached ) ) { return $cached; }
		global $wpdb; $t = self::table();
		$since = strtotime( 'today' ) - ( $days - 1 ) * DAY_IN_SECONDS;
		$rows = $wpdb->get_results( $wpdb->prepare(
			"SELECT FLOOR((ts-%d)/86400) AS d,
			 SUM(type IN ('firewall','bot','country')) AS attacks,
			 SUM(type='login') AS logins,
			 SUM(type='spam') AS spam,
			 SUM(type='bot') AS bots
			 FROM $t WHERE ts>=%d GROUP BY d", $since, $since ) );
		$out = array();
		for ( $i = 0; $i < $days; $i++ ) { $out[ $i ] = array( 'day' => $since + $i * DAY_IN_SECONDS, 'attacks' => 0, 'logins' => 0, 'spam' => 0, 'bots' => 0 ); }
		foreach ( (array) $rows as $r ) {
			$i = (int) $r->d;
			if ( isset( $out[ $i ] ) ) { $out[ $i ]['attacks'] = (int) $r->attacks; $out[ $i ]['logins'] = (int) $r->logins; $out[ $i ]['spam'] = (int) $r->spam; $out[ $i ]['bots'] = (int) ( $r->bots ?? 0 ); }
		}
		set_transient( 'ss_daily_' . $days, $out, 60 );
		return $out;
	}
	public static function rows() {
		global $wpdb; $t = self::table();
		return (int) $wpdb->get_var( "SELECT COUNT(*) FROM $t" );
	}
}
