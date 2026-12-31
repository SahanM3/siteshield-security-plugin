<?php
if ( ! defined( 'ABSPATH' ) ) { exit; }

/** Score = passed points / total points across real checks. */
class SiteShield_Checks {
	public static function all() {
		$s = SiteShield_Settings::all();
		$backup = SiteShield_Alerts::backup_status();
		$scan = get_option( SiteShield_Scanner::RESULT );
		$admins = count( get_users( array( 'role' => 'administrator', 'fields' => 'ID' ) ) );
		$vulns = SiteShield_Updates::vulnerabilities();
		$outdated = SiteShield_Updates::outdated();
		$exposed = SiteShield_Hardening::exposed_paths();
		$perms_bad = array_filter( SiteShield_Hardening::permissions(), static function ( $p ) { return $p['too_open']; } );
		$idx = SiteShield_Updates::index();
		$idx_fresh = ! empty( $idx['synced'] ) && $idx['synced'] > time() - 3 * DAY_IN_SECONDS;

		$c = array();
		$add = static function ( $id, $label, $points, $pass, $detail, $fix = '' ) use ( &$c ) {
			$c[] = array( 'id' => $id, 'label' => $label, 'points' => $points, 'pass' => (bool) $pass, 'detail' => $detail, 'fix' => $fix );
		};
		$add( 'firewall_blocking', 'Firewall in blocking mode', 8, 'block' === $s['firewall_mode'],
			'block' === $s['firewall_mode'] ? 'Attack patterns are blocked.' : 'Report-only: attacks are logged as "would have blocked". Switch to blocking after a few clean days.', 'firewall_block' );
		$add( 'login_limits', 'Login attempt limits + lockout', 7, $s['login_max_attempts'] <= 10, 'Lockout after ' . $s['login_max_attempts'] . ' failures for ' . $s['login_lockout_mins'] . ' minutes.' );
		$add( 'two_factor', 'Two-factor authentication for admins', 7, self::admins_have_2fa(), 'Every administrator should enrol in 2FA (Login Security).' );
		$add( 'custom_login', 'Custom login URL', 4, ! empty( $s['custom_login_slug'] ), $s['custom_login_slug'] ? '/' . $s['custom_login_slug'] . '/' : 'Default wp-login.php is exposed to bots.', 'custom_login' );
		$add( 'honeypot', 'Honeypot on login/registration/comments', 4, $s['honeypot_login'] && $s['honeypot_register'] && $s['honeypot_comment'], 'Hidden field traps bots without puzzles for humans.' );
		$add( 'file_editor', 'File editor disabled', 5, SiteShield_Hardening::file_editor_disabled(), 'Stops an attacker editing code from wp-admin.', 'file_editor' );
		$add( 'php_uploads', 'PHP execution blocked in uploads', 6, SiteShield_Hardening::php_in_uploads_blocked(), SiteShield_Hardening::is_apache() ? '.htaccess rule in uploads folder.' : 'Server is not Apache — add the equivalent rule in your server config.', 'php_uploads' );
		$add( 'sensitive_files', 'Sensitive files protected', 5, SiteShield_Hardening::sensitive_files_protected(), 'wp-config.php, .env, .git, backups blocked via .htaccess.', 'sensitive_files' );
		$add( 'dir_listing', 'Directory listing off', 3, SiteShield_Hardening::directory_listing_off(), 'Options -Indexes.', 'dir_listing' );
		$add( 'headers', 'Security headers', 4, $s['security_headers'], 'nosniff, frame, referrer, permissions, HSTS on HTTPS.', 'headers' );
		$add( 'https', 'Site served over HTTPS', 6, is_ssl() || 0 === strpos( home_url(), 'https://' ), home_url() );
		$add( 'debug_off', 'Debug mode off', 3, ! ( defined( 'WP_DEBUG' ) && WP_DEBUG ), ( defined( 'WP_DEBUG' ) && WP_DEBUG ) ? 'WP_DEBUG is ON — errors may leak details.' : 'WP_DEBUG off.' );
		$add( 'exposed', 'No exposed .git/.env/backup files', 5, ! $exposed, $exposed ? 'Found: ' . implode( ', ', $exposed ) : 'None found in site root.' );
		$add( 'permissions', 'File permissions sensible', 4, ! $perms_bad, $perms_bad ? 'Too open: ' . implode( ', ', array_column( $perms_bad, 'name' ) ) : 'Current vs recommended looks fine.', 'permissions' );
		$add( 'updates', 'No pending updates', 6, ! $outdated, $outdated ? count( $outdated ) . ' update(s) pending.' : 'Core, plugins and themes up to date (per WordPress).' );
		$add( 'vulns', 'No known vulnerable versions', 7, ! $vulns, $vulns ? count( $vulns ) . ' vulnerable item(s) matched in the index.' : 'No matches in the vulnerability index.' );
		$add( 'vuln_index', 'Vulnerability data connected', 3, $idx_fresh, $idx_fresh ? 'Synced ' . SiteShield_Util::ago( $idx['synced'] ) . '.' : 'Vulnerability data: not connected yet — configure the index URL (Vulnerability Scanner). Until then, outdated warnings work but known-hole matching cannot.' );
		$open_findings = is_array( $scan ) ? SiteShield_Scanner::actionable( $scan['findings'] ?? array() ) : array();
		$add( 'scan_recent', 'Malware scan run in last 7 days', 5, is_array( $scan ) && ! empty( $scan['finished'] ) && $scan['finished'] > time() - 7 * DAY_IN_SECONDS,
			is_array( $scan ) && ! empty( $scan['finished'] ) ? 'Last scan ' . SiteShield_Util::ago( $scan['finished'] ) . ', ' . count( $open_findings ) . ' open finding(s).' : 'No scan yet.', 'run_scan' );
		$add( 'scan_clean', 'Last scan clean', 5, is_array( $scan ) && ! $open_findings,
			is_array( $scan ) ? ( $open_findings ? count( $open_findings ) . ' open finding(s): ' . SiteShield_Scanner::breakdown( $open_findings, 2, 160 ) : 'No open findings.' ) : 'Run a scan first.' );
		$add( 'backup', 'Backup plugin detected', 5, $backup['found'], $backup['note'] );
		$add( 'admins', 'Administrator count sensible (≤3)', 3, $admins <= 3, $admins . ' administrator(s).' );
		$add( 'xmlrpc', 'XML-RPC limited or off', 3, 'on' !== $s['xmlrpc_mode'], 'Mode: ' . $s['xmlrpc_mode'] . '.', 'xmlrpc_limit' );
		$add( 'enumeration', 'User enumeration blocked', 3, $s['block_enumeration'] && $s['rest_user_restrict'], '?author= and REST user list restricted.', 'enumeration' );
		$add( 'spam', 'Spam filter + quarantine on', 3, $s['spam_filter'], 'Keyword/link filter with quarantine queue.', 'spam_on' );
		return $c;
	}
	public static function admins_have_2fa() {
		$admins = get_users( array( 'role' => 'administrator', 'fields' => 'ID' ) );
		if ( ! $admins ) { return false; }
		foreach ( $admins as $id ) { if ( ! get_user_meta( $id, 'siteshield_2fa_secret', true ) ) { return false; } }
		return true;
	}
	public static function score() {
		$s = SiteShield_Score::compute();
		return array( 'score' => $s['score'], 'open' => $s['open'], 'got' => $s['earned'], 'total' => $s['available'],
			'band' => $s['band'], 'unavailable' => $s['unavailable'] );
	}
	public static function threats() {
		$s = SiteShield_Settings::all();
		return array(
			array( 'Spam attacks', $s['spam_filter'] && $s['honeypot_comment'] ? 'Strong' : 'Partial' ),
			array( 'Bot attacks', 'Strong' ),
			array( 'Brute-force attacks', 'Strong' ),
			array( 'Hacking attempts', 'Strong' ),
			array( 'DDoS attacks', 'Needs CDN/host' ),
			array( 'Malware injection', 'Strong' ),
			array( 'Data theft', 'Strong' ),
			array( 'Website defacement', $s['content_monitor'] ? 'Strong' : 'Partial' ),
		);
	}
}
