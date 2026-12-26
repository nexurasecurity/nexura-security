<?php
namespace Nexura_Security;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Class Reinfection_Risk
 * 
 * Evaluates the total risk level of all detected persistence mechanisms.
 */
class Reinfection_Risk {

    /**
     * Calculate total risk score from evidence.
     * 
     * @param array $evidence Array of detected persistence mechanisms.
     * @return array Array containing total score and risk level (Low, Medium, High, Critical)
     */
    public function calculate_risk( $evidence ) {
        if ( empty( $evidence ) ) {
            return [
                'score' => 0,
                'level' => 'Clean'
            ];
        }

        // The worst finding decides. Several harmless findings never add up to a serious one;
        // each further serious finding raises the score a little.
        $worst   = 0;
        $serious = 0;
        foreach ( $evidence as $item ) {
            $score = isset( $item['risk'] ) ? (int) $item['risk'] : 50;
            $worst = max( $worst, $score );
            if ( $score >= 60 ) {
                $serious++;
            }
        }
        $final_score = min( 100, $worst + 5 * max( 0, $serious - 1 ) );

        $level = 'Low';
        if ( $final_score >= 85 ) {
            $level = 'Critical';
        } elseif ( $final_score >= 70 ) {
            $level = 'High';
        } elseif ( $final_score >= 40 ) {
            $level = 'Medium';
        }

        return [
            'score' => $final_score,
            'level' => $level
        ];
    }
}
