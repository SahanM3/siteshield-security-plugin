<?php
if ( ! defined( 'ABSPATH' ) ) { exit; }

/**
 * Emergency recovery: a signed, single-use, expiring unlock link so a
 * legitimate owner is never permanently locked out. Only the token hash
 * is stored. Generating a link requires manage_options (or it is emailed
 * to the site admin address only).
 */
class SiteShield_Recovery {
	const OPTION = 'siteshield_recovery';

	public static function init() {
		add_action( 'init', array( __CLASS__, 'handle' ), 3 );
	}

	/** Create a recovery link for a user. Returns URL or WP_Error. */
	public static function generate( $user_id, $hours = 24 ) {
		$user = get_userdata( $user_id );
		if ( ! $user ) { return new WP_Error( 'ss_rec', 'User not found.' ); }
		$token = bin2hex( random_bytes( 32 ) );
		$all = (array) get_option( self::OPTION, array() );
		$all[ $user_id ] = array(
			'hash'    => hash( 'sha256', $token ),
			'expires' => time() + max( 1, (int) $hours ) * HOUR_IN_SECONDS,
			'created' => time(),
			'used'    => 0,
		);
		update_option( self::OPTION, $all, false );
		SiteShield_Log::add( 'user', 'warn', 'Emergency recovery link generated for "' . $user->user_login . '" (expires in ' . (int) $hours . 'h, single use).' );
		return add_query_arg(
			array( 'ss_recovery' => $token, 'uid' => $user_id ),
			home_url( '/' )
		);
	}

	/** Email a fresh recovery link to the site admin address only. */
	public static function email_unlock( $user_id ) {
		$url = self::generate( $user_id );
		if ( is_wp_error( $url ) ) { return $url; }
		$to = get_option( 'admin_email' );
		$sent = wp_mail(
			$to,
			'[SiteShield] Emergency unlock link',
			"Use this single-use link within 24 hours to unlock and sign in:\n\n" . $url . "\n\nIf you did not request this, ignore it and check SiteShield → Activity Logs.\nSite: " . home_url( '/' )
		);
		return $sent ? true : new WP_Error( 'ss_rec', 'wp_mail failed — check site email/SMTP setup.' );
	}

	public static function status( $user_id ) {
		$all = (array) get_option( self::OPTION, array() );
		if ( empty( $all[ $user_id ] ) ) { return array( 'active' => false ); }
		$r = $all[ $user_id ];
		return array(
			'active'  => empty( $r['used'] ) && $r['expires'] > time(),
			'expires' => $r['expires'],
			'used'    => ! empty( $r['used'] ),
		);
	}

	public static function revoke( $user_id ) {
		$all = (array) get_option( self::OPTION, array() );
		unset( $all[ $user_id ] );
		update_option( self::OPTION, $all, false );
	}

	public static function handle() {
		if ( empty( $_GET['ss_recovery'] ) || empty( $_GET['uid'] ) ) { return; } // phpcs:ignore -- token is the credential.
		$token = sanitize_text_field( wp_unslash( $_GET['ss_recovery'] ) ); // phpcs:ignore
		$uid = (int) $_GET['uid']; // phpcs:ignore
		$all = (array) get_option( self::OPTION, array() );
		$r = $all[ $uid ] ?? null;
		$fail = static function () {
			status_header( 403 );
			wp_die( esc_html__( 'This recovery link is invalid, expired, or already used. Generate a new one from SiteShield → Login Security, or rename the plugin folder via your host file manager as a last resort.', 'siteshield' ), esc_html__( 'Recovery link invalid', 'siteshield' ), array( 'response' => 403 ) );
		};
		if ( ! $r || ! empty( $r['used'] ) || $r['expires'] < time() ) { $fail(); }
		if ( ! hash_equals( $r['hash'], hash( 'sha256', $token ) ) ) {
			SiteShield_Log::add( 'login', 'alert', 'Invalid emergency recovery token presented for user ID ' . $uid . '.' );
			$fail();
		}
		$user = get_userdata( $uid );
		if ( ! $user ) { $fail(); }
		// Single use: burn it before signing in.
		$all[ $uid ]['used'] = time();
		update_option( self::OPTION, $all, false );
		// Clear lockouts for this account and IP.
		delete_transient( 'ss_lock_user_' . md5( strtolower( $user->user_login ) ) );
		delete_transient( 'ss_lock_' . md5( SiteShield_Util::ip() ) );
		SiteShield_Util::reset_counter( 'fail_' . SiteShield_Util::ip() );
		SiteShield_Util::reset_counter( 'fail_user_' . strtolower( $user->user_login ) );
		// Sign in.
		wp_set_current_user( $uid );
		wp_set_auth_cookie( $uid, false );
		do_action( 'wp_login', $user->user_login, $user );
		SiteShield_Alerts::notify( 'Emergency recovery link used', 'User "' . $user->user_login . '" signed in via emergency recovery link from ' . SiteShield_Util::ip() . '. If this was not you, change the password and review Activity Logs immediately.' );
		wp_safe_redirect( admin_url( 'admin.php?page=siteshield&tab=login&ss_msg=' . rawurlencode( 'Signed in via emergency recovery. Review your password and 2FA now.' ) ) );
		exit;
	}
}
