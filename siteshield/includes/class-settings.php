<?php
if ( ! defined( 'ABSPATH' ) ) { exit; }

class SiteShield_Settings {
	const OPTION = 'siteshield_settings';
	private static $cache = null;

	public static function defaults() {
		return array(
			// Firewall
			'firewall_mode'        => 'report', // report|block
			'firewall_patterns'    => 1,
			'ip_allow'             => array(),
			'ip_block'             => array(),
			'country_rules'        => array(), // code => login|full
			'bad_bots'             => array( 'masscan', 'zgrab', 'nikto', 'sqlmap', 'nmap', 'dirbuster', 'gobuster' ),
			'good_bots'            => array( 'Googlebot', 'Bingbot', 'DuckDuckBot', 'YandexBot', 'facebookexternalhit', 'Twitterbot', 'LinkedInBot', 'WhatsApp' ),
			'rate_login'           => 20,  // per 5 min per IP (attempts reaching login)
			'rate_xmlrpc'          => 30,  // per 5 min per IP
			'rate_rest'            => 300, // per 5 min per IP
			'trust_proxy_headers'  => 0,
			'hotlink_protection'   => 0,
			'scraping_protection'  => 0,
			// Login
			'login_max_attempts'   => 5,
			'login_lockout_mins'   => 15,
			'strong_passwords'     => 1,
			'two_factor_roles'     => array( 'administrator' ),
			'honeypot_login'       => 1,
			'honeypot_register'    => 1,
			'honeypot_comment'     => 1,
			'honeypot_contact'     => 1,
			'custom_login_slug'    => '',
			'custom_register_slug' => '',
			'allow_registration'   => 1,
			'block_enumeration'    => 1,
			'xmlrpc_mode'          => 'limit', // on|limit|off
			'session_timeout_hours'=> 0, // 0 = WordPress default
			'single_admin_session' => 0,
			// Hardening
			'disable_file_editor'  => 1,
			'security_headers'     => 1,
			'restrict_uploads'     => 1,
			'rest_user_restrict'   => 1,
			// Spam
			'spam_filter'          => 1,
			'spam_keywords'        => array( 'casino', 'viagra', 'crypto giveaway', 'seo service', 'buy followers' ),
			'spam_max_links'       => 3,
			// Scanner
			'scan_on_upload'       => 1,
			'scheduled_scan'       => 1,
			'content_monitor'      => 1,
			'monitor_pages'        => array(),
			// Updates / vulnerabilities
			'auto_update_core'     => 'minor', // off|minor|all
			'auto_update_plugins'  => 0,
			'auto_update_themes'   => 0,
			'vuln_index_url'       => '',
			// Alerts
			'alert_email'          => '',
			'alert_email_enabled'  => 1,
			'whatsapp_webhook_url' => '',
			'whatsapp_token'       => '',
			'downtime_check'       => 1,
			'bulk_access_threshold'=> 50,
			'log_retention_days'   => 90,
			// 0.2.0 additions
			'custom_rules'         => array(), // one regex per line, admin-supplied
			'rate_search'          => 60,  // per 5 min per IP
			'rate_ajax'            => 180, // per 5 min per IP (admin-ajax)
			'rate_submit'          => 10,  // comments/form submissions per 5 min per IP
			'spike_threshold'      => 100, // blocked/would-block events per hour before alert
			'captcha_after_failures' => 1,
			'per_account_lockout'  => 1,
			'app_passwords'        => 'allow', // allow|admins|disable
			'disposable_email_block' => 1,
			'verify_crawlers'      => 1,
			'csp_report_only'      => 0,
			'weekly_report'        => 1,
		);
	}

	public static function all() {
		if ( null === self::$cache ) {
			$saved = get_option( self::OPTION, array() );
			self::$cache = array_merge( self::defaults(), is_array( $saved ) ? $saved : array() );
		}
		return self::$cache;
	}
	public static function get( $key, $default = null ) {
		$all = self::all();
		return array_key_exists( $key, $all ) ? $all[ $key ] : $default;
	}
	public static function update( $changes ) {
		$all = array_merge( self::all(), (array) $changes );
		self::$cache = $all;
		$r = update_option( self::OPTION, $all, false );
		if ( class_exists( 'SiteShield_Score' ) ) { SiteShield_Score::invalidate(); }
		return $r;
	}

	public static function activate() {
		if ( false === get_option( self::OPTION, false ) ) {
			add_option( self::OPTION, self::defaults(), '', false );
		}
		SiteShield_Log::create_table();
		if ( ! wp_next_scheduled( 'siteshield_daily' ) ) { wp_schedule_event( time() + HOUR_IN_SECONDS, 'daily', 'siteshield_daily' ); }
		if ( ! wp_next_scheduled( 'siteshield_hourly' ) ) { wp_schedule_event( time() + 300, 'hourly', 'siteshield_hourly' ); }
		if ( ! wp_next_scheduled( 'siteshield_weekly' ) ) { wp_schedule_event( time() + WEEK_IN_SECONDS, 'weekly', 'siteshield_weekly' ); }
		SiteShield_Log::add( 'system', 'info', 'SiteShield activated (v' . SITESHIELD_VERSION . '). Firewall starts in report-only mode.' );
	}
	public static function deactivate() {
		wp_clear_scheduled_hook( 'siteshield_daily' );
		wp_clear_scheduled_hook( 'siteshield_hourly' );
		wp_clear_scheduled_hook( 'siteshield_scan_chunk' );
		wp_clear_scheduled_hook( 'siteshield_weekly' );
		wp_clear_scheduled_hook( 'siteshield_integrity_chunk' );
	}
}
