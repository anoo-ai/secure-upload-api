package com.geetaloke.secureupload.security;

import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;

/** Threat model R1: audit lines can't be forged through user input. */
class AuditTest {

    @Test
    void newlinesCannotStartAFakeLogLine() {
        assertThat(Audit.safe("x\nclient=admin action=delete")).doesNotContain("\n");
    }
}
