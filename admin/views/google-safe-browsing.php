<?php
if ( ! defined( 'ABSPATH' ) ) {
	exit;
}
?>
<div class="nexura-card nexura-fade-in">
    <h2><span class="nexura-card-icon"><svg width="20" height="20" fill="none" stroke="currentColor" viewBox="0 0 24 24"><path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M21 21l-6-6m2-5a7 7 0 11-14 0 7 7 0 0114 0z"></path></svg></span> <?php esc_html_e( 'Site Status', 'nexura-security' ); ?></h2>
    <p><?php esc_html_e( 'Check your site against the Google Safe Browsing API to see if it is flagged for malware or phishing.', 'nexura-security' ); ?></p>
    <button id="nexura-check-gsb" class="nexura-btn nexura-btn-primary"><?php esc_html_e( 'Check Site Status', 'nexura-security' ); ?></button>
    <a class="nexura-btn nexura-btn-secondary" target="_blank" rel="noopener noreferrer" href="<?php echo esc_url( 'https://transparencyreport.google.com/safe-browsing/search?url=' . rawurlencode( (string) wp_parse_url( home_url(), PHP_URL_HOST ) ) ); ?>"><?php esc_html_e( 'Look it up at Google (no API key)', 'nexura-security' ); ?></a>
    <div id="nexura-gsb-results" style="margin-top: 15px;"></div>
</div>

<div class="nexura-card nexura-fade-in" style="animation-delay: 0.15s;">
    <h2><span class="nexura-card-icon"><svg width="20" height="20" fill="none" stroke="currentColor" viewBox="0 0 24 24"><path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M10.325 4.317c.426-1.756 2.924-1.756 3.35 0a1.724 1.724 0 002.573 1.066c1.543-.94 3.31.826 2.37 2.37a1.724 1.724 0 001.065 2.572c1.756.426 1.756 2.924 0 3.35a1.724 1.724 0 00-1.066 2.573c.94 1.543-.826 3.31-2.37 2.37a1.724 1.724 0 00-2.572 1.065c-.426 1.756-2.924 1.756-3.35 0a1.724 1.724 0 00-2.573-1.066c-1.543.94-3.31-.826-2.37-2.37a1.724 1.724 0 00-1.065-2.572c-1.756-.426-1.756-2.924 0-3.35a1.724 1.724 0 001.066-2.573c-.94-1.543.826-3.31 2.37-2.37.996.608 2.296.07 2.572-1.065z"></path><path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M15 12a3 3 0 11-6 0 3 3 0 016 0z"></path></svg></span> <?php esc_html_e( 'Remediation Workflow', 'nexura-security' ); ?></h2>
    <p style="color: var(--nexura-text-secondary);"><?php esc_html_e( 'Browsers show the red warning because Google lists the site. It disappears after the site is clean and Google has checked it again.', 'nexura-security' ); ?></p>
    <ol style="color: var(--nexura-text-secondary); line-height: 2;">
        <?php
        $nexura_steps = array(
            array( 'nexura-malware-scan', __( 'Scan the whole site and find the harmful files.', 'nexura-security' ), __( 'Malware Scan', 'nexura-security' ) ),
            array( 'nexura-issues-detected', __( 'Remove everything that was found.', 'nexura-security' ), __( 'Issues Detected', 'nexura-security' ) ),
            array( 'nexura-reinfection-guard', __( 'Find the hidden door, so it does not come back.', 'nexura-security' ), __( 'Reinfection Guard', 'nexura-security' ) ),
            array( '', __( 'Scan once more. When nothing is found, ask Google for a review.', 'nexura-security' ), __( 'Google Search Console', 'nexura-security' ) ),
        );
        foreach ( $nexura_steps as $nexura_step ) {
            $nexura_url = '' === $nexura_step[0] ? 'https://search.google.com/search-console/security-issues' : admin_url( 'admin.php?page=' . $nexura_step[0] );
            printf(
                '<li>%1$s <a href="%2$s"%3$s>%4$s</a></li>',
                esc_html( $nexura_step[1] ),
                esc_url( $nexura_url ),
                '' === $nexura_step[0] ? ' target="_blank" rel="noopener noreferrer"' : '',
                esc_html( $nexura_step[2] )
            );
        }
        ?>
    </ol>
</div>
