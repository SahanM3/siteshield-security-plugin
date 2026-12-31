<?php
if ( ! defined( 'ABSPATH' ) ) { exit; }

/**
 * Roadmap v2 audit/report helpers: activity lifecycle hooks, database
 * audit (monitoring only — never blocks queries), SSL/DNS checks,
 * SEO baseline, weekly report, incident checklist, report export.
 */
class SiteShield_Audit {
	public static function init() {
		add_action( 'siteshield_weekly', array( __CLASS__, 'weekly_report' ) );
		add_action( 'siteshield_ssl_refresh', array( __CLASS__, 'ssl_refresh' ) );
		add_action( 'siteshield_dns_refresh', array( __CLASS__, 'dns_refresh' ) );
		add_action( 'wp_logout', array( __CLASS__, 'on_logout' ) );
		add_action( 'delete_user', array( __CLASS__, 'on_delete_user' ) );
		add_action( 'trashed_post', array( __CLASS__, 'on_trash_post' ) );
		add_action( 'deleted_post', array( __CLASS__, 'on_delete_post' ) );
		add_action( 'activated_plugin', array( __CLASS__, 'on_plugin_activated' ) );
		add_action( 'deactivated_plugin', array( __CLASS__, 'on_plugin_deactivated' ) );
		add_action( 'switch_theme', array( __CLASS__, 'on_switch_theme' ) );
		add_action( 'upgrader_process_complete', array( __CLASS__, 'on_upgrade' ), 10, 2 );
		// Application-password creation (WP 5.6+ fires this action).
		add_action( 'wp_create_application_password', array( __CLASS__, 'on_app_password' ), 10, 3 );
	}

	public static function on_logout( $user_id ) {
		$u = get_userdata( $user_id );
		SiteShield_Log::add( 'login', 'info', 'Logout: "' . ( $u ? $u->user_login : $user_id ) . '".' );
	}
	public static function on_delete_user( $user_id ) {
		$u = get_userdata( $user_id );
		SiteShield_Alerts::notify( 'User deleted', 'User "' . ( $u ? $u->user_login . '" (' . $u->user_email . ')' : 'ID ' . $user_id ) . ' was deleted by "' . wp_get_current_user()->user_login . '".' );
	}
	public static function on_trash_post( $post_id ) {
		SiteShield_Log::add( 'content', 'info', 'Post moved to trash: "' . get_the_title( $post_id ) . '" (#' . $post_id . ').' );
	}
	public static function on_delete_post( $post_id ) {
		SiteShield_Log::add( 'content', 'warn', 'Post permanently deleted (#' . $post_id . ').' );
	}
	public static function on_plugin_activated( $plugin ) {
		SiteShield_Log::add( 'system', 'warn', 'Plugin activated: ' . $plugin );
	}
	public static function on_plugin_deactivated( $plugin ) {
		SiteShield_Log::add( 'system', 'info', 'Plugin deactivated: ' . $plugin );
	}
	public static function on_switch_theme( $new_name ) {
		SiteShield_Alerts::notify( 'Theme switched', 'Active theme changed to "' . $new_name . '" by "' . wp_get_current_user()->user_login . '".' );
	}
	public static function on_upgrade( $upgrader, $options ) {
		$what = $options['type'] ?? 'item';
		SiteShield_Log::add( 'system', 'info', 'Update completed (' . $what . '): ' . implode( ', ', (array) ( $options['plugins'] ?? $options['themes'] ?? array() ) ) );
	}
	public static function on_app_password( $user_id, $app_id, $item ) {
		$u = get_userdata( $user_id );
		SiteShield_Alerts::notify( 'Application password created', 'An application password ("' . ( $item['name'] ?? 'unnamed' ) . '") was created for "' . ( $u ? $u->user_login : $user_id ) . '". These bypass normal login — remove it in Users → Profile if you do not recognise it.' );
	}

	/* ---------- Database audit (monitoring only) ---------- */
	public static function db_audit() {
		global $wpdb, $wp_roles;
		$out = array();
		// Rogue-admin review: admins who have never logged in via SiteShield record.
		$admins = get_users( array( 'role' => 'administrator' ) );
		$never = array();
		foreach ( $admins as $a ) {
			if ( ! get_user_meta( $a->ID, 'siteshield_last_login', true ) ) { $never[] = $a->user_login . ' (' . $a->user_email . ')'; }
		}
		$out[] = array(
			'label' => 'Administrator accounts',
			'status' => count( $admins ) <= 3 && ! $never ? 'ok' : 'review',
			'detail' => count( $admins ) . ' administrator(s).' . ( $never ? ' Never recorded logging in (review these): ' . implode( ', ', $never ) . '.' : ' All have recorded logins.' ),
		);
		// Capability audit: non-admin roles with dangerous caps.
		$danger = array( 'manage_options', 'install_plugins', 'edit_files', 'unfiltered_html', 'update_core' );
		$bad_roles = array();
		if ( $wp_roles ) {
			foreach ( $wp_roles->roles as $slug => $role ) {
				if ( 'administrator' === $slug ) { continue; }
				$caps = array_intersect( $danger, array_keys( array_filter( (array) ( $role['capabilities'] ?? array() ) ) ) );
				if ( $caps ) { $bad_roles[] = $slug . ' (' . implode( ', ', $caps ) . ')'; }
			}
		}
		$out[] = array(
			'label' => 'Role capabilities',
			'status' => $bad_roles ? 'review' : 'ok',
			'detail' => $bad_roles ? 'Non-admin roles with dangerous capabilities: ' . implode( '; ', $bad_roles ) . '.' : 'No non-admin role holds dangerous capabilities.',
		);
		// Suspicious cron hooks.
		$cron = _get_cron_array();
		$suspicious = array(); $overdue = 0;
		if ( is_array( $cron ) ) {
			foreach ( $cron as $ts => $hooks ) {
				if ( $ts < time() - DAY_IN_SECONDS ) { $overdue++; }
				foreach ( array_keys( (array) $hooks ) as $hook ) {
					if ( preg_match( '/eval|base64|shell|backdoor/i', $hook ) ) { $suspicious[] = $hook; }
				}
			}
		}
		$out[] = array(
			'label' => 'Scheduled tasks (cron)',
			'status' => $suspicious ? 'review' : 'ok',
			'detail' => ( $suspicious ? 'Suspicious hook names: ' . implode( ', ', array_unique( $suspicious ) ) . '. ' : 'No suspicious hook names. ' )
				. ( $overdue ? $overdue . ' overdue event(s) — WP-Cron may not be running (low traffic or DISABLE_WP_CRON without a server cron).' : 'No long-overdue events.' ),
		);
		// Widget script check.
		$widget_hits = array();
		foreach ( array( 'widget_text', 'widget_custom_html', 'widget_block' ) as $opt ) {
			$v = get_option( $opt );
			if ( $v && preg_match( '/<script|eval\s*\(/i', wp_json_encode( $v ) ) ) { $widget_hits[] = $opt; }
		}
		$out[] = array(
			'label' => 'Widget content',
			'status' => $widget_hits ? 'review' : 'ok',
			'detail' => $widget_hits ? 'Script-like code in widgets: ' . implode( ', ', $widget_hits ) . '. Review in Appearance → Widgets.' : 'No script-like code found in text/HTML widgets.',
		);
		// Table prefix + DB user note.
		$out[] = array(
			'label' => 'Database table prefix',
			'status' => 'wp_' === $wpdb->prefix ? 'review' : 'ok',
			'detail' => 'Prefix is "' . $wpdb->prefix . '".' . ( 'wp_' === $wpdb->prefix ? ' The default prefix is a minor hardening item only — changing it on a live site is risky; do it at install time or with a tested tool + backup.' : ' Non-default prefix in use.' ),
		);
		$out[] = array(
			'label' => 'Critical options',
			'status' => ( get_option( 'users_can_register' ) && 'administrator' === get_option( 'default_role' ) ) ? 'review' : 'ok',
			'detail' => 'Registration ' . ( get_option( 'users_can_register' ) ? 'open' : 'closed' ) . ', default role "' . get_option( 'default_role' ) . '".'
				. ( ( get_option( 'users_can_register' ) && 'administrator' === get_option( 'default_role' ) ) ? ' DANGER: anyone registering becomes administrator!' : '' ),
		);
		return $out;
	}

	/* ---------- SSL & DNS ---------- */
	public static function ssl_info( $force = false ) {
		$cached = get_transient( 'ss_ssl_info' );
		if ( false !== $cached && ! $force ) { return $cached; }
		if ( ! $force ) { // 0.2.2: no socket wait on tab load
			if ( ! wp_next_scheduled( 'siteshield_ssl_refresh' ) ) { wp_schedule_single_event( time() + 30, 'siteshield_ssl_refresh' ); }
			$host = wp_parse_url( home_url( '/' ), PHP_URL_HOST );
			return array( 'host' => $host, 'https' => 0 === strpos( home_url(), 'https://' ), 'checked' => 0, 'valid_to' => 0, 'issuer' => '', 'error' => '', 'pending' => true );
		}
		$host = wp_parse_url( home_url( '/' ), PHP_URL_HOST );
		$info = array( 'host' => $host, 'https' => 0 === strpos( home_url(), 'https://' ), 'checked' => time(), 'valid_to' => 0, 'issuer' => '', 'error' => '' );
		if ( $host ) {
			$ctx = stream_context_create( array( 'ssl' => array( 'capture_peer_cert' => true, 'verify_peer' => false, 'verify_peer_name' => false, 'SNI_enabled' => true, 'peer_name' => $host ) ) );
			$client = @stream_socket_client( 'ssl://' . $host . ':443', $errno, $errstr, 8, STREAM_CLIENT_CONNECT, $ctx );
			if ( $client ) {
				$params = stream_context_get_params( $client );
				$cert = $params['options']['ssl']['peer_certificate'] ?? null;
				if ( $cert && function_exists( 'openssl_x509_parse' ) ) {
					$parsed = openssl_x509_parse( $cert );
					$info['valid_to'] = (int) ( $parsed['validTo_time_t'] ?? 0 );
					$info['issuer'] = $parsed['issuer']['O'] ?? ( $parsed['issuer']['CN'] ?? '' );
				}
				fclose( $client );
			} else {
				$info['error'] = 'Could not open an SSL connection to ' . $host . ':443 (' . $errstr . ').';
			}
		}
		set_transient( 'ss_ssl_info', $info, DAY_IN_SECONDS );
		return $info;
	}

	public static function ssl_refresh() { self::ssl_info( true ); }
	public static function dns_refresh() { self::dns_info( true ); }
	public static function mixed_content() {
		$cached = get_transient( 'ss_mixed_content' );
		if ( is_array( $cached ) ) { return $cached; }
		global $wpdb;
		$host = wp_parse_url( home_url( '/' ), PHP_URL_HOST );
		$rows = $wpdb->get_results( $wpdb->prepare(
			"SELECT ID, post_title FROM {$wpdb->posts} WHERE post_status='publish' AND post_content LIKE %s LIMIT 50",
			'%http://' . $wpdb->esc_like( $host ) . '%'
		) );
		$rows = $rows ?: array();
		set_transient( 'ss_mixed_content', $rows, HOUR_IN_SECONDS );
		return $rows;
	}

	public static function dns_info( $force = false ) {
		$cached = get_transient( 'ss_dns_info' );
		if ( false !== $cached && ! $force ) { return $cached; }
		if ( ! $force ) { // 0.2.2: no DNS wait on tab load
			if ( ! wp_next_scheduled( 'siteshield_dns_refresh' ) ) { wp_schedule_single_event( time() + 30, 'siteshield_dns_refresh' ); }
			$host = wp_parse_url( home_url( '/' ), PHP_URL_HOST );
			return array( 'host' => $host, 'records' => array(), 'spf' => false, 'dmarc' => false, 'checked' => 0, 'pending' => true );
		}
		$host = wp_parse_url( home_url( '/' ), PHP_URL_HOST );
		$info = array( 'host' => $host, 'records' => array(), 'spf' => false, 'dmarc' => false, 'checked' => time() );
		if ( $host && function_exists( 'dns_get_record' ) ) {
			foreach ( array( DNS_A, DNS_AAAA, DNS_MX, DNS_NS, DNS_CNAME ) as $type ) {
				$recs = @dns_get_record( $host, $type );
				if ( $recs ) { $info['records'] = array_merge( $info['records'], $recs ); }
			}
			$txt = @dns_get_record( $host, DNS_TXT );
			foreach ( (array) $txt as $r ) {
				if ( ! empty( $r['txt'] ) && 0 === stripos( $r['txt'], 'v=spf1' ) ) { $info['spf'] = true; }
			}
			$dmarc = @dns_get_record( '_dmarc.' . $host, DNS_TXT );
			foreach ( (array) $dmarc as $r ) {
				if ( ! empty( $r['txt'] ) && false !== stripos( $r['txt'], 'v=DMARC1' ) ) { $info['dmarc'] = true; }
			}
		}
		set_transient( 'ss_dns_info', $info, DAY_IN_SECONDS );
		return $info;
	}

	/* ---------- SEO baseline ---------- */
	public static function seo_baseline( $set = false ) {
		$base = get_option( 'siteshield_seo_baseline' );
		$current = array(
			'canonical' => home_url( '/' ),
			'sitemap_posts' => (int) wp_count_posts( 'post' )->publish + (int) wp_count_posts( 'page' )->publish,
			'blogname' => get_bloginfo( 'name' ),
			'blogdescription' => get_bloginfo( 'description' ),
		);
		if ( $set || ! is_array( $base ) ) {
			$current['set'] = time();
			update_option( 'siteshield_seo_baseline', $current, false );
			return array( 'baseline' => $current, 'changes' => array() );
		}
		$changes = array();
		foreach ( array( 'canonical', 'blogname', 'blogdescription' ) as $k ) {
			if ( ( $base[ $k ] ?? '' ) !== $current[ $k ] ) { $changes[] = $k . ': "' . ( $base[ $k ] ?? '' ) . '" → "' . $current[ $k ] . '"'; }
		}
		return array( 'baseline' => $base, 'changes' => $changes, 'current' => $current );
	}

	/* ---------- Reports ---------- */
	public static function weekly_report() {
		if ( ! SiteShield_Settings::get( 'weekly_report' ) ) { return; }
		$score = SiteShield_Score::compute();
		$since = time() - 7 * DAY_IN_SECONDS;
		$scan = get_option( SiteShield_Scanner::RESULT );
		$lines = array(
			'Your weekly SiteShield summary for ' . home_url( '/' ),
			'',
			'Security score: ' . $score['score'] . '/100 (' . $score['band'] . ')',
			'Threats blocked/would-have-blocked (7 days): ' . SiteShield_Log::count_since( array( 'firewall', 'bot', 'country' ), $since ),
			'Login events (7 days): ' . SiteShield_Log::count_since( array( 'login' ), $since ),
			'Spam events (7 days): ' . SiteShield_Log::count_since( array( 'spam' ), $since ),
			'Last malware scan: ' . ( is_array( $scan ) && ! empty( $scan['finished'] ) ? SiteShield_Util::ago( $scan['finished'] ) . ', ' . count( SiteShield_Scanner::actionable( $scan['findings'] ?? array() ) ) . ' open finding(s)' : 'never — please run one' ),
			'Pending updates: ' . count( SiteShield_Updates::outdated() ),
			'',
			'Top fixes:',
		);
		$fixes = SiteShield_Score::top_fixes( 5 );
		if ( ! $fixes ) { $lines[] = '- None. Everything checked is passing.'; }
		foreach ( $fixes as $f ) { $lines[] = '- ' . $f['label'] . ' (+' . $f['points'] . ' pts): ' . $f['detail']; }
		$lines[] = '';
		$lines[] = 'Open SiteShield in wp-admin for exact breakdowns.';
		$to = SiteShield_Settings::get( 'alert_email' ) ?: get_option( 'admin_email' );
		if ( $to ) { wp_mail( $to, '[' . get_bloginfo( 'name' ) . '] SiteShield weekly summary — score ' . $score['score'] . '/100', implode( "\n", $lines ) ); }
		SiteShield_Log::add( 'system', 'info', 'Weekly summary sent (score ' . $score['score'] . '/100).' );
	}

	public static function report_text() {
		$score = SiteShield_Score::compute();
		$out = array();
		$out[] = 'SiteShield security report — ' . home_url( '/' );
		$out[] = 'Generated: ' . wp_date( 'Y-m-d H:i:s' ) . ' · Plugin v' . SITESHIELD_VERSION;
		$out[] = 'Score: ' . $score['score'] . '/100 (' . $score['band'] . ') — earned ' . $score['earned'] . ' of ' . $score['available'] . ' checked points'
			. ( $score['unavailable'] ? '; ' . $score['unavailable'] . ' points not checked yet (excluded)' : '' );
		$out[] = '';
		foreach ( $score['categories'] as $cat ) {
			$out[] = '## ' . $cat['label'] . ' — ' . $cat['earned'] . '/' . $cat['available'] . ' (weight ' . $cat['weight'] . ')';
			foreach ( $cat['checks'] as $c ) {
				$out[] = '- [' . strtoupper( $c['status'] ) . '] ' . $c['label'] . ' (' . $c['earned'] . '/' . $c['points'] . '): ' . $c['detail'];
			}
			$out[] = '';
		}
		$scan = get_option( SiteShield_Scanner::RESULT );
		$out[] = 'Last scan: ' . ( is_array( $scan ) && ! empty( $scan['finished'] ) ? wp_date( 'Y-m-d H:i', $scan['finished'] ) : 'never' );
		foreach ( SiteShield_Scanner::open_findings() as $f ) {
			$out[] = '- Finding: ' . ( $f['title'] ?? '' ) . ' — ' . ( $f['detail'] ?? '' );
		}
		$out[] = '';
		$out[] = 'Honest limits: no plugin promises 100% protection. DDoS needs a CDN/host. Vulnerability data, WhatsApp and country data need their external services connected.';
		return implode( "\n", $out );
	}

	/* ---------- Incident checklist ---------- */
	public static function incident_steps() {
		return array(
			'detected'    => 'Detected — note what you saw and when',
			'triage'      => 'Triage — check Activity Logs + last scan findings',
			'investigating' => 'Investigating — identify affected files/users/posts',
			'contained'   => 'Contained — quarantine files, remove rogue admins, block IPs',
			'eradication' => 'Eradication — clean/repair, rotate salts, force logout everyone',
			'recovery'    => 'Recovery — restore clean backup if needed, reset admin passwords, re-scan clean',
			'resolved'    => 'Resolved — approve new baselines, export incident report',
		);
	}
	public static function incident_state() {
		$s = get_option( 'siteshield_incident', array() );
		return is_array( $s ) ? $s : array();
	}
	public static function incident_set( $step, $done, $note = '' ) {
		$s = self::incident_state();
		$s[ $step ] = array( 'done' => (bool) $done, 'ts' => time(), 'note' => sanitize_text_field( $note ), 'by' => wp_get_current_user()->user_login );
		update_option( 'siteshield_incident', $s, false );
		SiteShield_Log::add( 'incident', 'warn', 'Incident step "' . $step . '" marked ' . ( $done ? 'done' : 'not done' ) . ( $note ? ': ' . $note : '' ) . '.' );
	}

	/** Rotate salts in wp-config.php. Backup kept in quarantine folder. */
	public static function rotate_salts() {
		$file = ABSPATH . 'wp-config.php';
		if ( ! file_exists( $file ) || ! is_writable( $file ) ) {
			return new WP_Error( 'ss_salts', 'wp-config.php is not writable by the web server. Rotate salts manually via your host file manager (wordpress.org secret-key service), then everyone must log in again.' );
		}
		$content = (string) file_get_contents( $file );
		$names = array( 'AUTH_KEY', 'SECURE_AUTH_KEY', 'LOGGED_IN_KEY', 'NONCE_KEY', 'AUTH_SALT', 'SECURE_AUTH_SALT', 'LOGGED_IN_SALT', 'NONCE_SALT' );
		foreach ( $names as $n ) {
			$pattern = "/define\(\s*'" . $n . "'\s*,\s*'[^']*'\s*\)/";
			if ( ! preg_match( $pattern, $content ) ) {
				return new WP_Error( 'ss_salts', 'Could not find ' . $n . ' in wp-config.php in the expected format. Nothing changed — rotate manually.' );
			}
			$new = wp_generate_password( 64, true, true );
			$content = preg_replace( $pattern, "define( '" . $n . "', '" . str_replace( "'", "\\'", $new ) . "' )", $content, 1 );
		}
		$up = wp_upload_dir();
		$dir = trailingslashit( $up['basedir'] ) . 'siteshield-quarantine';
		wp_mkdir_p( $dir );
		if ( ! file_exists( $dir . '/.htaccess' ) ) { file_put_contents( $dir . '/.htaccess', "Require all denied\n" ); }
		file_put_contents( $dir . '/wp-config-backup-' . time() . '.quarantined', (string) file_get_contents( $file ) );
		if ( false === file_put_contents( $file, $content ) ) {
			return new WP_Error( 'ss_salts', 'Writing wp-config.php failed. Nothing changed.' );
		}
		SiteShield_Alerts::notify( 'Security salts rotated', 'All login sessions were invalidated. Everyone must log in again. A wp-config backup is in the SiteShield quarantine folder.' );
		return true;
	}

	public static function force_logout_all( $keep_current = true ) {
		$users = get_users( array( 'fields' => 'ID' ) );
		$current = get_current_user_id();
		foreach ( $users as $id ) {
			if ( $keep_current && (int) $id === $current ) {
				$sessions = WP_Session_Tokens::get_instance( $id );
				$token = wp_get_session_token();
				foreach ( array_keys( $sessions->get_all() ) as $t ) {
					if ( hash( 'sha256', $token ) !== $t ) { $sessions->destroy( $t ); }
				}
				continue;
			}
			WP_Session_Tokens::get_instance( $id )->destroy_all();
		}
		SiteShield_Log::add( 'incident', 'warn', 'Force logout: all users signed out' . ( $keep_current ? ' (current admin session kept)' : '' ) . '.' );
		return count( $users );
	}

	public static function reset_admin_passwords() {
		$admins = get_users( array( 'role' => 'administrator' ) );
		$sent = 0;
		foreach ( $admins as $a ) {
			$key = get_password_reset_key( $a );
			if ( is_wp_error( $key ) ) { continue; }
			$url = network_site_url( 'wp-login.php?action=rp&key=' . $key . '&login=' . rawurlencode( $a->user_login ), 'login' );
			if ( wp_mail( $a->user_email, '[' . get_bloginfo( 'name' ) . '] Password reset requested by SiteShield', "An administrator asked SiteShield to reset all admin passwords.\n\nSet a new password:\n" . $url . "\n\nIf you did not expect this, contact the site owner." ) ) { $sent++; }
		}
		SiteShield_Log::add( 'incident', 'warn', 'Password reset links sent to ' . $sent . ' administrator(s).' );
		return $sent;
	}
}
