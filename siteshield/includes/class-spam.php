<?php
if ( ! defined( 'ABSPATH' ) ) { exit; }

class SiteShield_Spam {
	public static function init() {
		add_action( 'comment_form_after_fields', array( __CLASS__, 'comment_honeypot' ) );
		add_action( 'comment_form_logged_in_after', array( __CLASS__, 'comment_honeypot' ) );
		add_filter( 'pre_comment_approved', array( __CLASS__, 'filter_comment' ), 10, 2 );
		// Generic form hook: contact-form plugins can call
		// apply_filters('siteshield_form_spam_check', false, $_POST) — true = spam.
		add_filter( 'siteshield_form_spam_check', array( __CLASS__, 'generic_form_check' ), 10, 2 );
	}
	public static function comment_honeypot() {
		if ( SiteShield_Settings::get( 'honeypot_comment' ) ) {
			echo '<p style="position:absolute;left:-9999px;top:-9999px" aria-hidden="true"><label>Leave empty<input type="text" name="ss_hp_website" tabindex="-1" autocomplete="off" value=""></label></p>';
		}
	}
	public static function disposable_domains() {
		return array( 'mailinator.com', 'tempmail.com', 'temp-mail.org', '10minutemail.com', 'guerrillamail.com', 'yopmail.com', 'throwawaymail.com', 'getnada.com', 'sharklasers.com', 'dispostable.com', 'maildrop.cc', 'fakeinbox.com' );
	}
	public static function is_disposable( $email ) {
		$domain = strtolower( substr( strrchr( (string) $email, '@' ) ?: '', 1 ) );
		return $domain && in_array( $domain, self::disposable_domains(), true );
	}
	public static function submission_rate_exceeded() {
		$n = SiteShield_Util::bump( 'rate_submit_' . SiteShield_Util::ip(), 300 );
		return $n > max( 1, (int) SiteShield_Settings::get( 'rate_submit', 10 ) );
	}
	public static function generic_form_check( $is_spam, $data ) {
		if ( self::submission_rate_exceeded() ) {
			SiteShield_Log::add( 'spam', 'warn', 'Form submission rate limit exceeded — submission blocked.' );
			return true;
		}
		if ( ! SiteShield_Settings::get( 'honeypot_contact' ) ) { return $is_spam; }
		if ( ! empty( $data['ss_hp_website'] ) ) {
			SiteShield_Log::add( 'spam', 'warn', 'Contact/enquiry honeypot tripped — submission blocked.' );
			return true;
		}
		$text = isset( $data['message'] ) ? (string) $data['message'] : '';
		return $is_spam || self::content_score( $text ) >= 3;
	}
	public static function content_score( $text, $author = '', $email = '' ) {
		$score = 0; $lower = strtolower( (string) $text );
		foreach ( (array) SiteShield_Settings::get( 'spam_keywords', array() ) as $kw ) {
			if ( $kw && false !== strpos( $lower, strtolower( $kw ) ) ) { $score += 2; }
		}
		$links = preg_match_all( '#https?://#i', (string) $text );
		if ( $links > (int) SiteShield_Settings::get( 'spam_max_links', 3 ) ) { $score += 2; }
		if ( preg_match( '/\[url=|<a\s+href/i', (string) $text ) ) { $score += 1; }
		if ( $email && self::is_disposable( $email ) ) { $score += 2; }
		return $score;
	}
	public static function filter_comment( $approved, $commentdata ) {
		if ( ! SiteShield_Settings::get( 'spam_filter' ) ) { return $approved; }
		if ( self::submission_rate_exceeded() ) {
			SiteShield_Log::add( 'spam', 'warn', 'Comment rate limit exceeded — quarantined.' );
			add_filter( 'comment_post', static function ( $id ) { update_comment_meta( $id, '_ss_quarantine', 'rate-limit' ); } );
			return 'spam';
		}
		if ( SiteShield_Settings::get( 'honeypot_comment' ) && ! empty( $_POST['ss_hp_website'] ) ) { // phpcs:ignore
			SiteShield_Log::add( 'spam', 'warn', 'Comment honeypot tripped — quarantined.' );
			add_filter( 'comment_post', static function ( $id ) { update_comment_meta( $id, '_ss_quarantine', 'honeypot' ); } );
			return 'spam';
		}
		$score = self::content_score( $commentdata['comment_content'] ?? '', $commentdata['comment_author'] ?? '', $commentdata['comment_author_email'] ?? '' );
		if ( $score >= 3 ) {
			SiteShield_Log::add( 'spam', 'warn', 'Comment quarantined by content filter (score ' . $score . ') from ' . SiteShield_Util::ip() . '.' );
			add_filter( 'comment_post', static function ( $id ) { update_comment_meta( $id, '_ss_quarantine', 'content' ); } );
			return 'spam';
		}
		return $approved;
	}
	public static function quarantine() {
		return get_comments( array( 'status' => 'spam', 'number' => 50, 'meta_key' => '_ss_quarantine' ) ); // phpcs:ignore
	}
}
