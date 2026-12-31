<?php
if ( ! defined( 'WP_UNINSTALL_PLUGIN' ) ) { exit; }
global $wpdb;
// Options.
foreach ( array( 'siteshield_settings', 'siteshield_scan_state', 'siteshield_scan_result', 'siteshield_vuln_index', 'siteshield_uptime', 'siteshield_content_baseline', 'siteshield_content_changes', 'siteshield_scan_history', 'siteshield_quarantine', 'siteshield_file_baseline', 'siteshield_file_changes', 'siteshield_file_history', 'siteshield_score_history', 'siteshield_vuln_history', 'siteshield_incident', 'siteshield_recovery', 'siteshield_seo_baseline' ) as $opt ) {
	delete_option( $opt );
}
// Log table.
$wpdb->query( "DROP TABLE IF EXISTS {$wpdb->prefix}siteshield_log" ); // phpcs:ignore
// User meta (2FA, last login).
$wpdb->query( "DELETE FROM {$wpdb->usermeta} WHERE meta_key LIKE 'siteshield_%'" ); // phpcs:ignore
// Cron.
wp_clear_scheduled_hook( 'siteshield_daily' );
wp_clear_scheduled_hook( 'siteshield_hourly' );
wp_clear_scheduled_hook( 'siteshield_scan_chunk' );
wp_clear_scheduled_hook( 'siteshield_weekly' );
wp_clear_scheduled_hook( 'siteshield_integrity_chunk' );
// Note: .htaccess blocks added by one-click fixes are left in place on purpose
// (they keep protecting the site); remove "# BEGIN SiteShield" blocks manually if unwanted.
