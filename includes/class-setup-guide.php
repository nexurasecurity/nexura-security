<?php
namespace Nexura_Security;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Class Setup_Guide
 *
 * Short checklist on the dashboard for new installations. It disappears when every step is
 * done or when the owner hides it.
 */
class Setup_Guide {

	const DONE = 'NEXURA_setup_guide_done';

	public function init() {
		add_action( 'wp_ajax_nexura_hide_setup_guide', [ $this, 'ajax_hide' ] );
	}

	public function ajax_hide() {
		check_ajax_referer( 'nexura_hide_setup_guide' );
		if ( ! \Nexura_Security::can_manage_security() ) {
			wp_die( -1, 403 );
		}
		update_option( self::DONE, 1, false );
		wp_send_json_success();
	}

	/**
	 * The steps with their real state.
	 *
	 * @return array[]
	 */
	public static function get_steps() {
		$user_id    = get_current_user_id();
		$recipients = implode( ', ', (array) Alert_System::get_recipients() );
		$alerts_on  = '1' === (string) get_option( 'NEXURA_enable_email_alerts', '1' );

		return [
			[
				'done'  => (int) get_option( 'NEXURA_last_completed_scan_time', 0 ) > 0,
				'title' => __( 'Run the first malware scan', 'nexura-security' ),
				'text'  => __( 'Checks your files and database. Later, every plugin or theme is also checked shortly after you update it.', 'nexura-security' ),
				'link'  => admin_url( 'admin.php?page=nexura-malware-scan' ),
				'label' => __( 'Start scan', 'nexura-security' ),
			],
			[
				'done'  => '1' === (string) get_user_meta( $user_id, 'NEXURA_2fa_enabled', true ) || (bool) get_user_meta( $user_id, Passkeys::META_KEYS, true ),
				'title' => __( 'Protect your own login', 'nexura-security' ),
				'text'  => __( 'Add two-factor authentication or a passkey, so a stolen password alone is not enough.', 'nexura-security' ),
				'link'  => admin_url( 'admin.php?page=nexura-login-security' ),
				'label' => __( 'Set up 2FA', 'nexura-security' ),
			],
			[
				'done'  => in_array( (string) get_option( 'NEXURA_enable_waf', 'protecting' ), [ 'protecting', '1' ], true ),
				'title' => __( 'Switch on the firewall', 'nexura-security' ),
				'text'  => __( 'Stops known attacks before they reach your plugins.', 'nexura-security' ),
				'link'  => admin_url( 'admin.php?page=nexura-settings' ),
				'label' => __( 'Open settings', 'nexura-security' ),
			],
			[
				'done'  => $alerts_on && '' !== $recipients,
				'title' => __( 'Get warned by email', 'nexura-security' ),
				/* translators: %s: email address */
				'text'  => $alerts_on && '' !== $recipients ? sprintf( __( 'Warnings are sent to %s.', 'nexura-security' ), $recipients ) : __( 'Email alerts are switched off. You would not hear about an attack.', 'nexura-security' ),
				'link'  => admin_url( 'admin.php?page=nexura-settings' ),
				'label' => __( 'Open settings', 'nexura-security' ),
			],
		];
	}

	/**
	 * Prints the checklist on the dashboard.
	 */
	public static function render() {
		if ( get_option( self::DONE ) || ! \Nexura_Security::can_manage_security() ) {
			return;
		}
		$steps = self::get_steps();
		$done  = count( array_filter( wp_list_pluck( $steps, 'done' ) ) );
		if ( count( $steps ) === $done ) {
			update_option( self::DONE, 1, false );
			return;
		}
		?>
		<div class="nexura-card" id="nexura-setup-guide">
			<div style="display:flex; justify-content:space-between; align-items:center; gap:16px; flex-wrap:wrap; margin-bottom:12px;">
				<h2 style="margin:0;"><?php esc_html_e( 'Finish your protection', 'nexura-security' ); ?></h2>
				<span style="color:var(--nexura-text-muted);">
					<?php
					/* translators: 1: finished steps, 2: all steps */
					echo esc_html( sprintf( __( '%1$d of %2$d done', 'nexura-security' ), $done, count( $steps ) ) );
					?>
					&nbsp;
					<button type="button" id="nexura-setup-hide" class="button-link" style="color:var(--nexura-text-muted);"><?php esc_html_e( 'Hide', 'nexura-security' ); ?></button>
				</span>
			</div>
			<ul style="margin:0;">
				<?php foreach ( $steps as $step ) : ?>
					<li style="display:flex; align-items:center; gap:14px; flex-wrap:wrap; padding:12px 0; margin:0; border-top:1px solid var(--nexura-border);">
						<svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="<?php echo $step['done'] ? '#10b981' : '#f59e0b'; ?>" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true" style="flex:none;"><circle cx="12" cy="12" r="9"></circle><path d="<?php echo $step['done'] ? 'M8.5 12l2.5 2.5 4.5-5' : 'M12 8v4m0 4h.01'; ?>"></path></svg>
						<span style="flex:1 1 260px;">
							<strong><?php echo esc_html( $step['title'] ); ?></strong>
							<span class="screen-reader-text"><?php echo $step['done'] ? esc_html__( 'Done', 'nexura-security' ) : esc_html__( 'Not done yet', 'nexura-security' ); ?></span><br>
							<span style="color:var(--nexura-text-muted);"><?php echo esc_html( $step['text'] ); ?></span>
						</span>
						<?php if ( ! $step['done'] ) : ?>
							<a class="nexura-btn nexura-btn-secondary" href="<?php echo esc_url( $step['link'] ); ?>"><?php echo esc_html( $step['label'] ); ?></a>
						<?php endif; ?>
					</li>
				<?php endforeach; ?>
			</ul>
		</div>
		<script>
		document.getElementById( 'nexura-setup-hide' ).addEventListener( 'click', function () {
			var data = new FormData();
			data.append( 'action', 'nexura_hide_setup_guide' );
			data.append( '_ajax_nonce', <?php echo wp_json_encode( wp_create_nonce( 'nexura_hide_setup_guide' ) ); ?> );
			fetch( <?php echo wp_json_encode( admin_url( 'admin-ajax.php' ) ); ?>, { method: 'POST', credentials: 'same-origin', body: data } );
			document.getElementById( 'nexura-setup-guide' ).style.display = 'none';
		} );
		</script>
		<?php
	}
}
