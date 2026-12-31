<?php
if ( ! defined( 'ABSPATH' ) ) { exit; }

class SiteShield_Alerts {
	public static function init() {
		add_action( 'siteshield_hourly', array( __CLASS__, 'hourly' ) );
		add_action( 'siteshield_daily', array( __CLASS__, 'daily' ) );
		// Sensitive actions.
		add_action( 'user_register', array( __CLASS__, 'on_user_register' ) );
		add_action( 'set_user_role', array( __CLASS__, 'on_role_change' ), 10, 3 );
		add_action( 'profile_update', array( __CLASS__, 'on_profile_update' ), 10, 2 );
		add_action( 'after_password_reset', array( __CLASS__, 'on_password_reset' ) );
		add_action( 'admin_init', array( __CLASS__, 'watch_export_and_bulk' ) );
	}

	public static function notify( $subject, $body, $severity = 'alert' ) {
		SiteShield_Log::add( 'alert', $severity, $subject );
		$site = get_bloginfo( 'name' );
		$full = $body . "\n\nSite: " . home_url( '/' ) . "\nTime: " . wp_date( 'Y-m-d H:i:s' );
		if ( SiteShield_Settings::get( 'alert_email_enabled' ) ) {
			$to = SiteShield_Settings::get( 'alert_email' ) ?: get_option( 'admin_email' );
			if ( $to ) { wp_mail( $to, '[' . $site . '] SiteShield: ' . $subject, $full ); }
		}
		$url = SiteShield_Settings::get( 'whatsapp_webhook_url' );
		if ( $url ) {
			// WhatsApp delivery needs a provider (e.g. WhatsApp Business API gateway).
			// We POST a JSON payload to the configured webhook; the provider sends it.
			$headers = array( 'Content-Type' => 'application/json' );
			$token = SiteShield_Settings::get( 'whatsapp_token' );
			if ( $token ) { $headers['Authorization'] = 'Bearer ' . $token; }
			wp_remote_post( $url, array(
				'timeout' => 5, 'headers' => $headers,
				'body' => wp_json_encode( array( 'event' => 'siteshield_alert', 'subject' => $subject, 'message' => $full, 'site' => home_url( '/' ) ) ),
			) );
		}
	}

	public static function test_whatsapp() {
		$url = SiteShield_Settings::get( 'whatsapp_webhook_url' );
		if ( ! $url ) { return new WP_Error( 'ss_wa', 'No WhatsApp webhook URL configured yet. Add your provider webhook first.' ); }
		$headers = array( 'Content-Type' => 'application/json' );
		$token = SiteShield_Settings::get( 'whatsapp_token' );
		if ( $token ) { $headers['Authorization'] = 'Bearer ' . $token; }
		$r = wp_remote_post( $url, array( 'timeout' => 8, 'headers' => $headers,
			'body' => wp_json_encode( array( 'event' => 'siteshield_test', 'message' => 'SiteShield test alert from ' . home_url( '/' ) ) ) ) );
		if ( is_wp_error( $r ) ) { return $r; }
		$code = wp_remote_retrieve_response_code( $r );
		return ( $code >= 200 && $code < 300 ) ? true : new WP_Error( 'ss_wa', 'Provider responded HTTP ' . $code );
	}

	public static function hourly() {
		if ( SiteShield_Settings::get( 'downtime_check' ) ) { self::downtime_check(); }
		if ( SiteShield_Settings::get( 'content_monitor' ) ) { SiteShield_Scanner::content_check( false ); }
	}
	public static function daily() {
		SiteShield_Log::prune();
		SiteShield_Score::compute(); // Records daily score history.
		if ( SiteShield_Integrity::baseline() ) { SiteShield_Integrity::check( true ); }
		if ( SiteShield_Settings::get( 'scheduled_scan' ) ) { SiteShield_Scanner::start_scan( 'scheduled' ); }
		SiteShield_Updates::maybe_sync_index();
	}

	/**
	 * Self-check from inside the site. Honest limit: if the whole server is
	 * down this cannot run — an external uptime monitor is recommended.
	 */
	public static function downtime_check() {
		$r = wp_remote_get( home_url( '/' ), array( 'timeout' => 10, 'redirection' => 2 ) );
		$ok = ! is_wp_error( $r ) && wp_remote_retrieve_response_code( $r ) < 500;
		$prev = get_option( 'siteshield_uptime', array() );
		$state = array( 'ok' => $ok, 'checked' => time(), 'code' => is_wp_error( $r ) ? 0 : wp_remote_retrieve_response_code( $r ) );
		update_option( 'siteshield_uptime', $state, false );
		if ( ! $ok && ( empty( $prev ) || ! empty( $prev['ok'] ) ) ) {
			self::notify( 'Site may be down', 'Homepage self-check failed (HTTP ' . $state['code'] . '). Note: this check runs inside WordPress; use an external monitor for true downtime alerts.' );
		} elseif ( $ok && ! empty( $prev ) && empty( $prev['ok'] ) ) {
			SiteShield_Log::add( 'uptime', 'info', 'Site back up (self-check OK).' );
		}
		return $state;
	}

	public static function on_user_register( $user_id ) {
		$u = get_userdata( $user_id );
		if ( $u && in_array( 'administrator', (array) $u->roles, true ) ) {
			self::notify( 'New administrator created', 'User "' . $u->user_login . '" (' . $u->user_email . ') was created with administrator role.' );
		} else {
			SiteShield_Log::add( 'user', 'info', 'New user registered: ' . ( $u ? $u->user_login : $user_id ) );
		}
	}
	public static function on_role_change( $user_id, $role, $old_roles ) {
		$u = get_userdata( $user_id );
		$msg = 'Role changed for "' . ( $u ? $u->user_login : $user_id ) . '": ' . implode( ',', (array) $old_roles ) . ' → ' . $role;
		if ( 'administrator' === $role ) { self::notify( 'User promoted to administrator', $msg ); }
		else { SiteShield_Log::add( 'user', 'warn', $msg ); }
	}
	public static function on_profile_update( $user_id, $old ) {
		$u = get_userdata( $user_id );
		if ( $u && $old && $u->user_email !== $old->user_email ) {
			self::notify( 'User email changed', '"' . $u->user_login . '" email changed from ' . $old->user_email . ' to ' . $u->user_email . '.' );
		}
	}
	public static function on_password_reset( $user ) {
		SiteShield_Log::add( 'user', 'warn', 'Password reset for "' . $user->user_login . '".' );
	}

	public static function watch_export_and_bulk() {
		if ( ! current_user_can( 'export' ) && ! current_user_can( 'list_users' ) ) { return; }
		// phpcs:ignore WordPress.Security.NonceVerification.Recommended -- detection only; core verifies its own nonce.
		$action = isset( $_REQUEST['action'] ) ? sanitize_key( wp_unslash( $_REQUEST['action'] ) ) : '';
		$page = isset( $GLOBALS['pagenow'] ) ? $GLOBALS['pagenow'] : '';
		if ( 'export.php' === $page && isset( $_GET['download'] ) ) { // phpcs:ignore
			self::notify( 'Data export downloaded', 'User "' . wp_get_current_user()->user_login . '" downloaded a WordPress export.' );
		}
		if ( in_array( $page, array( 'users.php', 'edit.php' ), true ) && in_array( $action, array( 'delete', 'bulk_delete' ), true ) ) {
			$n = isset( $_REQUEST['users'] ) ? count( (array) $_REQUEST['users'] ) : ( isset( $_REQUEST['post'] ) ? count( (array) $_REQUEST['post'] ) : 0 ); // phpcs:ignore
			$threshold = (int) SiteShield_Settings::get( 'bulk_access_threshold', 50 );
			if ( $n >= $threshold ) {
				self::notify( 'Bulk action above threshold', 'User "' . wp_get_current_user()->user_login . '" bulk-deleted ' . $n . ' items (threshold ' . $threshold . ').' );
			}
		}
	}

	/** Backup status: honest detection only; we are not a backup product. */
	public static function backup_status() {
		$known = array(
			'updraftplus/updraftplus.php' => 'UpdraftPlus',
			'backwpup/backwpup.php' => 'BackWPup',
			'backupbuddy/backupbuddy.php' => 'BackupBuddy',
			'wpvivid-backuprestore/wpvivid-backuprestore.php' => 'WPvivid',
			'duplicator/duplicator.php' => 'Duplicator',
			'all-in-one-wp-migration/all-in-one-wp-migration.php' => 'All-in-One WP Migration',
		);
		if ( ! function_exists( 'is_plugin_active' ) ) { require_once ABSPATH . 'wp-admin/includes/plugin.php'; }
		foreach ( $known as $file => $name ) {
			if ( is_plugin_active( $file ) ) {
				return array( 'found' => true, 'plugin' => $name,
					'note' => $name . ' is active. Encryption/off-site status: unknown to SiteShield — verify in ' . $name . ' settings.' );
			}
		}
		return array( 'found' => false, 'plugin' => '', 'note' => 'No known backup plugin detected. Install one and keep tested off-site backups.' );
	}
}
