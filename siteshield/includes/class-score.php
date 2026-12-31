<?php
if ( ! defined( 'ABSPATH' ) ) { exit; }

/**
 * Weighted score engine (Roadmap v2 weights, total 100).
 * Malware 20 · Vulnerability 20 · Firewall 15 · Login 10 ·
 * File integrity 10 · Hardening 10 · SSL/HTTPS 5 · Backup 5 ·
 * Activity monitoring 5.
 * Failed checks lose points. Unavailable checks ("Not checked yet")
 * are excluded from the denominator — never counted as a pass.
 * Critical active findings cap the band below "Good".
 */
class SiteShield_Score {
	private static $cache = null;

	public static function invalidate() { self::$cache = null; delete_transient( 'ss_score_cache' ); }
	public static function compute() {
		if ( null !== self::$cache ) { return self::$cache; }
		// 0.2.2 perf: full check suite is cached 2 min (invalidated on
		// settings/actions/scan/integrity/index changes) so tab clicks
		// do not re-run every check on every page load.
		$cached = get_transient( 'ss_score_cache' );
		if ( is_array( $cached ) && isset( $cached['score'], $cached['categories'] ) ) { self::$cache = $cached; return $cached; }
		$s = SiteShield_Settings::all();
		$cats = array();
		$add_cat = static function ( $key, $label, $weight ) use ( &$cats ) {
			$cats[ $key ] = array( 'key' => $key, 'label' => $label, 'weight' => $weight, 'checks' => array() );
		};
		$add = static function ( $cat, $label, $points, $status, $detail, $fix = '', $tab = '', $earned = null ) use ( &$cats ) {
			if ( null === $earned ) { $earned = 'pass' === $status ? $points : 0; }
			$cats[ $cat ]['checks'][] = array(
				'label' => $label, 'points' => $points, 'earned' => $earned,
				'status' => $status, 'detail' => $detail, 'fix' => $fix, 'tab' => $tab,
			);
		};

		// --- Malware 20 ---
		$add_cat( 'malware', 'Malware status', 20 );
		$scan = get_option( SiteShield_Scanner::RESULT );
		$findings = SiteShield_Scanner::open_findings();
		$has_scan = is_array( $scan ) && ! empty( $scan['finished'] );
		$fresh = $has_scan && $scan['finished'] > time() - 7 * DAY_IN_SECONDS;
		$add( 'malware', 'Malware scan run in last 7 days', 6,
			$has_scan ? ( $fresh ? 'pass' : 'fail' ) : 'fail',
			$has_scan ? 'Last scan ' . SiteShield_Util::ago( $scan['finished'] ) . '.' : 'No scan yet — run one.',
			'run_scan', 'malware' );
		$add( 'malware', 'No open malware findings', 10,
			! $has_scan ? 'unavailable' : ( $findings ? 'fail' : 'pass' ),
			! $has_scan ? 'Not checked yet — run a scan first.' : ( $findings ? count( $findings ) . ' open finding(s): ' . SiteShield_Scanner::breakdown( $findings, 2, 160 ) : 'Last scan found nothing open.' ),
			'', 'malware' );
		$add( 'malware', 'Scan on upload', 2, $s['scan_on_upload'] ? 'pass' : 'fail',
			$s['scan_on_upload'] ? 'Executable uploads are blocked.' : 'Uploads are not scanned.', 'scan_on_upload', 'malware' );
		$add( 'malware', 'Scheduled daily scan', 2, $s['scheduled_scan'] ? 'pass' : 'fail',
			$s['scheduled_scan'] ? 'Daily chunked scan scheduled.' : 'No scheduled scan.', 'scheduled_scan', 'malware' );

		// --- Vulnerability 20 ---
		$add_cat( 'vuln', 'Vulnerability status', 20 );
		$idx = SiteShield_Updates::index();
		$connected = ! empty( $idx['synced'] );
		$idx_fresh = $connected && $idx['synced'] > time() - 3 * DAY_IN_SECONDS;
		$vulns = SiteShield_Updates::vulnerabilities();
		$outdated = SiteShield_Updates::outdated();
		$add( 'vuln', 'Vulnerability data connected', 6,
			$connected ? ( $idx_fresh ? 'pass' : 'fail' ) : 'unavailable',
			$connected ? ( $idx_fresh ? 'Synced ' . SiteShield_Util::ago( $idx['synced'] ) . '.' : 'Data is stale (synced ' . SiteShield_Util::ago( $idx['synced'] ) . ').' )
				: 'Vulnerability data: not connected yet. Until your index server is connected, SiteShield can warn about outdated items but not which versions have known holes.',
			'', 'vuln' );
		$add( 'vuln', 'No known vulnerable versions', 8,
			! $connected ? 'unavailable' : ( $vulns ? 'fail' : 'pass' ),
			! $connected ? 'Not checked yet — vulnerability data is not connected.' : ( $vulns ? count( $vulns ) . ' vulnerable item(s) matched.' : 'No matches in the vulnerability data.' ),
			'', 'vuln' );
		$add( 'vuln', 'No pending updates', 4, $outdated ? 'fail' : 'pass',
			$outdated ? count( $outdated ) . ' update(s) pending.' : 'Core, plugins and themes up to date (per WordPress).', '', 'vuln' );
		$add( 'vuln', 'Auto-updates for security releases', 2,
			'off' !== $s['auto_update_core'] ? 'pass' : 'fail',
			'Core auto-update mode: ' . $s['auto_update_core'] . '.', 'auto_update_minor', 'vuln' );

		// --- Firewall 15 ---
		$add_cat( 'firewall', 'Firewall protection', 15 );
		$mode = $s['firewall_mode'];
		$add( 'firewall', 'Firewall blocking attacks', 6,
			'report' === $mode ? 'fail' : 'pass',
			'report' === $mode ? 'Report-only: attacks are logged as "would have blocked". Switch to Blocking after a few clean days.'
				: ( 'strict' === $mode ? 'Strict mode: blocking with extra probes.' : 'Blocking mode is on.' ),
			'firewall_block', 'firewall', 'report' === $mode ? 2 : 6 );
		$add( 'firewall', 'Attack patterns on', 4, $s['firewall_patterns'] ? 'pass' : 'fail',
			'SQLi / XSS / traversal / RCE / LFI / SSRF / upload probes.', 'firewall_patterns', 'firewall' );
		$add( 'firewall', 'Rate limits configured', 3, 'pass',
			'Login ' . $s['rate_login'] . ', XML-RPC ' . $s['rate_xmlrpc'] . ', REST ' . $s['rate_rest'] . ', search ' . ( $s['rate_search'] ?? 60 ) . ' per 5 min per IP.', '', 'firewall' );
		$add( 'firewall', 'Bad-bot rules on', 2, ! empty( $s['bad_bots'] ) ? 'pass' : 'fail',
			count( (array) $s['bad_bots'] ) . ' bad-bot patterns; good bots allowed' . ( ! empty( $s['verify_crawlers'] ) ? '; fake Googlebot/Bingbot verified by reverse DNS.' : '.' ), '', 'bot' );

		// --- Login 10 ---
		$add_cat( 'login', 'Login security', 10 );
		$add( 'login', 'Login limits + lockout', 2, $s['login_max_attempts'] <= 10 ? 'pass' : 'fail',
			'Lockout after ' . $s['login_max_attempts'] . ' failures for ' . $s['login_lockout_mins'] . ' minutes (per IP and per account).', '', 'login' );
		$add( 'login', 'Two-factor for administrators', 3, SiteShield_Checks::admins_have_2fa() ? 'pass' : 'fail',
			SiteShield_Checks::admins_have_2fa() ? 'Every administrator has 2FA.' : 'At least one administrator has no 2FA enrolled.', '', 'login' );
		$add( 'login', 'Custom login URL', 1, ! empty( $s['custom_login_slug'] ) ? 'pass' : 'fail',
			$s['custom_login_slug'] ? '/' . $s['custom_login_slug'] . '/' : 'Default wp-login.php is exposed to bots.', 'custom_login', 'login' );
		$add( 'login', 'Honeypot + timing trap', 1, $s['honeypot_login'] && $s['honeypot_register'] ? 'pass' : 'fail',
			'Hidden field + instant-submit trap on login/registration.', '', 'login' );
		$add( 'login', 'Strong password policy', 1, $s['strong_passwords'] ? 'pass' : 'fail',
			'12+ chars with upper/lower/number on password change.', '', 'login' );
		$add( 'login', 'User enumeration blocked', 1, $s['block_enumeration'] && $s['rest_user_restrict'] ? 'pass' : 'fail',
			'?author= and REST user list restricted.', 'enumeration', 'login' );
		$add( 'login', 'XML-RPC limited or off', 1, 'on' !== $s['xmlrpc_mode'] ? 'pass' : 'fail',
			'Mode: ' . $s['xmlrpc_mode'] . '.', 'xmlrpc_limit', 'login' );

		// --- File integrity 10 ---
		$add_cat( 'integrity', 'File integrity', 10 );
		$baseline = SiteShield_Integrity::baseline();
		$changes = SiteShield_Integrity::changes();
		$add( 'integrity', 'File baseline built', 4, $baseline ? 'pass' : 'unavailable',
			$baseline ? count( $baseline['hashes'] ) . ' plugin/theme/config files hashed ' . SiteShield_Util::ago( $baseline['built'] ) . '.'
				: 'Not checked yet — build the baseline so unexpected file changes can be spotted.', 'build_baseline', 'integrity' );
		$add( 'integrity', 'No unexplained file changes', 4,
			! $baseline ? 'unavailable' : ( $changes ? 'fail' : 'pass' ),
			! $baseline ? 'Not checked yet — no baseline.' : ( $changes ? count( $changes ) . ' changed file(s) to review.' : 'Files match the baseline (last check).' ),
			'', 'integrity' );
		$content_changes = (array) get_option( 'siteshield_content_changes', array() );
		$add( 'integrity', 'Content (defacement) monitor', 2,
			$s['content_monitor'] && ! $content_changes ? 'pass' : 'fail',
			$content_changes ? count( $content_changes ) . ' monitored page(s) changed unexpectedly.' : 'Homepage/key pages hashed; unexpected changes alert you.',
			'', 'integrity' );

		// --- Hardening 10 ---
		$add_cat( 'hardening', 'WordPress hardening', 10 );
		$perms_bad = array_filter( SiteShield_Hardening::permissions(), static function ( $p ) { return $p['too_open']; } );
		$exposed = SiteShield_Hardening::exposed_paths();
		$salts = SiteShield_Hardening::salts_check();
		$debug_log = SiteShield_Hardening::debug_log();
		$add( 'hardening', 'File editor disabled', 2, SiteShield_Hardening::file_editor_disabled() ? 'pass' : 'fail',
			'Stops code editing from wp-admin.', 'file_editor', 'hardening' );
		$add( 'hardening', 'PHP blocked in uploads', 2,
			SiteShield_Hardening::php_in_uploads_blocked() ? 'pass' : ( SiteShield_Hardening::is_apache() ? 'fail' : 'unavailable' ),
			SiteShield_Hardening::php_in_uploads_blocked() ? '.htaccess rule in uploads.' : ( SiteShield_Hardening::is_apache() ? 'Add the uploads .htaccess rule.' : 'Not checked yet — server is not Apache; add the equivalent server rule.' ),
			'php_uploads', 'hardening' );
		$add( 'hardening', 'Sensitive files protected', 1, SiteShield_Hardening::sensitive_files_protected() ? 'pass' : 'fail',
			'wp-config.php, .env, .git, backups blocked.', 'sensitive_files', 'hardening' );
		$add( 'hardening', 'Directory listing off', 1, SiteShield_Hardening::directory_listing_off() ? 'pass' : 'fail',
			'Options -Indexes.', 'dir_listing', 'hardening' );
		$add( 'hardening', 'Security headers', 1, $s['security_headers'] ? 'pass' : 'fail',
			'nosniff, frame, referrer, permissions, HSTS on HTTPS. CSP is report-only until staged.', 'headers', 'hardening' );
		$add( 'hardening', 'File permissions sensible', 2, ! $perms_bad ? 'pass' : 'fail',
			$perms_bad ? 'Too open: ' . implode( ', ', array_column( $perms_bad, 'name' ) ) . '.' : 'Current vs recommended looks fine.',
			'permissions', 'hardening' );
		$debug_on = defined( 'WP_DEBUG' ) && WP_DEBUG;
		$add( 'hardening', 'Debug/exposed files/salts', 1,
			( ! $debug_on && ! $exposed && $salts['ok'] && ! $debug_log['found'] ) ? 'pass' : 'fail',
			trim( ( $debug_on ? 'WP_DEBUG is ON. ' : '' ) . ( $exposed ? 'Exposed: ' . implode( ', ', $exposed ) . '. ' : '' )
				. ( ! $salts['ok'] ? 'Weak salts: ' . implode( ', ', $salts['weak'] ) . '. ' : '' )
				. ( $debug_log['found'] ? 'debug.log present (' . $debug_log['path'] . ').' : '' ) ) ?: 'Debug off, no exposed files, salts strong, no debug.log.',
			'', 'hardening' );

		// --- SSL 5 ---
		$add_cat( 'ssl', 'SSL/HTTPS', 5 );
		$https = is_ssl() || 0 === strpos( home_url(), 'https://' );
		$ssl = get_transient( 'ss_ssl_info' );
		$add( 'ssl', 'Site served over HTTPS', 3, $https ? 'pass' : 'fail', home_url(), '', 'ssl' );
		if ( ! $https ) {
			$add( 'ssl', 'Certificate valid', 2, 'unavailable', 'Not checked yet — site is not on HTTPS.', '', 'ssl' );
		} elseif ( false === $ssl || empty( $ssl['valid_to'] ) ) {
			$add( 'ssl', 'Certificate valid', 2, 'unavailable', 'Not checked yet — open SSL & DNS to check the certificate.', '', 'ssl' );
		} else {
			$days = (int) floor( ( $ssl['valid_to'] - time() ) / DAY_IN_SECONDS );
			$add( 'ssl', 'Certificate valid', 2, $days > 14 ? 'pass' : 'fail',
				$days >= 0 ? 'Expires in ' . $days . ' day(s)' . ( $ssl['issuer'] ? ' (issuer: ' . $ssl['issuer'] . ')' : '' ) . '.' : 'Certificate EXPIRED ' . abs( $days ) . ' day(s) ago.',
				'', 'ssl' );
		}

		// --- Backup 5 ---
		$add_cat( 'backup', 'Backup protection', 5 );
		$backup = SiteShield_Alerts::backup_status();
		$add( 'backup', 'Backup plugin detected', 3, $backup['found'] ? 'pass' : 'fail', $backup['note'], '', 'backups' );
		$add( 'backup', 'Backups encrypted & off-site', 2, 'unavailable',
			'Not checked yet — SiteShield cannot verify another plugin\'s encryption/off-site status. Confirm in your backup plugin and test a restore.', '', 'backups' );

		// --- Activity 5 ---
		$add_cat( 'activity', 'Activity monitoring', 5 );
		$add( 'activity', 'Activity log kept', 2, (int) $s['log_retention_days'] >= 30 ? 'pass' : 'fail',
			'Retention ' . $s['log_retention_days'] . ' days, ' . SiteShield_Log::rows() . ' rows.', '', 'activity' );
		$add( 'activity', 'Email alerts on', 1, $s['alert_email_enabled'] ? 'pass' : 'fail',
			'Lockouts, findings, new admins, exports, downtime.', '', 'settings' );
		$add( 'activity', 'Downtime self-check', 1, $s['downtime_check'] ? 'pass' : 'fail',
			'Hourly self-check (external monitor still recommended).', '', 'settings' );
		$add( 'activity', 'Weekly summary', 1, ! empty( $s['weekly_report'] ) ? 'pass' : 'fail',
			'Plain-language weekly email with score and top fixes.', '', 'reports' );

		// Totals.
		$earned = 0; $available = 0; $unavailable = 0; $open = 0;
		foreach ( $cats as $key => $cat ) {
			$ce = 0; $ca = 0; $cu = 0;
			foreach ( $cat['checks'] as $c ) {
				if ( 'unavailable' === $c['status'] ) { $cu += $c['points']; continue; }
				$ca += $c['points']; $ce += $c['earned'];
				if ( 'fail' === $c['status'] ) { $open++; }
			}
			$cats[ $key ]['earned'] = $ce;
			$cats[ $key ]['available'] = $ca;
			$cats[ $key ]['unavailable'] = $cu;
			$earned += $ce; $available += $ca; $unavailable += $cu;
		}
		$score = $available ? (int) round( $earned / $available * 100 ) : 0;
		// Critical cap: active critical findings cannot show "Good".
		$critical = array_filter( $findings, static function ( $f ) {
			list( $sev ) = SiteShield_Scanner::explain( $f['kind'] ?? '' );
			return 'Critical' === $sev;
		} );
		$capped = false;
		if ( $critical && $score > 74 ) { $score = 74; $capped = true; }
		$band = $score >= 90 ? 'Good' : ( $score >= 75 ? 'Fair — a few fixes' : ( $score >= 50 ? 'Needs attention' : 'At risk' ) );

		self::$cache = array(
			'score' => $score, 'band' => $band, 'earned' => $earned, 'available' => $available,
			'unavailable' => $unavailable, 'open' => $open, 'categories' => $cats, 'capped' => $capped,
		);
		set_transient( 'ss_score_cache', self::$cache, 120 );
		self::record_history( $score );
		return self::$cache;
	}

	public static function record_history( $score ) {
		$today = gmdate( 'Y-m-d' );
		$history = (array) get_option( 'siteshield_score_history', array() );
		if ( ( $history[ $today ] ?? null ) === $score ) { return; }
		$history[ $today ] = $score;
		ksort( $history );
		update_option( 'siteshield_score_history', array_slice( $history, -90, null, true ), false );
	}

	/** Failed checks sorted by points recoverable. */
	public static function top_fixes( $limit = 6 ) {
		$score = self::compute();
		$fixes = array();
		foreach ( $score['categories'] as $cat ) {
			foreach ( $cat['checks'] as $c ) {
				if ( 'fail' === $c['status'] ) {
					$c['points'] = $c['points'] - $c['earned']; // recoverable
					$c['category'] = $cat['label'];
					$fixes[] = $c;
				}
			}
		}
		usort( $fixes, static function ( $a, $b ) { return $b['points'] <=> $a['points']; } );
		return array_slice( $fixes, 0, $limit );
	}

	public static function verdict() {
		$score = self::compute();
		$findings = SiteShield_Scanner::open_findings();
		if ( $findings ) {
			return 'Action needed: ' . count( $findings ) . ' scan issue(s) to review — ' . SiteShield_Scanner::breakdown( $findings, 1, 120 ) . '.';
		}
		if ( 0 === $score['open'] ) {
			return 'Your site is protected. Everything checked is passing' . ( $score['unavailable'] ? ' (' . $score['unavailable'] . ' points not checked yet — see score breakdown).' : '.' );
		}
		return 'Your site is protected, with ' . $score['open'] . ' thing' . ( 1 === $score['open'] ? '' : 's' ) . ' to improve. Start with the recommendations below.';
	}
}
