package com.empreendedorismo.authservice.unit;

import com.empreendedorismo.authservice.validator.CpfValidator;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import static org.assertj.core.api.Assertions.assertThat;

@DisplayName("AUTH-001/AUTH-002: CPF Validator")
class CpfValidatorTest {

    private final CpfValidator validator = new CpfValidator();

    @Nested
    @DisplayName("Valid CPFs")
    class ValidCpfs {

        @Test
        @DisplayName("AUTH-001: should validate CPF with correct check digits")
        void shouldValidateCpfWithCorrectCheckDigits() {
            assertThat(validator.isValid("52998224725")).isTrue();
        }

        @Test
        @DisplayName("AUTH-001: should validate CPF ignoring formatting")
        void shouldValidateCpfIgnoringFormatting() {
            assertThat(validator.isValid("529.982.247-25")).isTrue();
        }

        @Test
        @DisplayName("AUTH-001: should consider another invalidated CPF ")
        void shouldConsiderAnotherInvalidatedCpf() {
            assertThat(validator.isValid("115.827.380-08")).isFalse();
        }
    }

    @Nested
    @DisplayName("Invalid CPFs")
    class InvalidCpfs {

        @ParameterizedTest(name = "should reject CPF with all same digits: {0}")
        @ValueSource(strings = {
                "11111111111", "22222222222", "33333333333",
                "44444444444", "55555555555", "66666666666",
                "77777777777", "88888888888", "99999999999", "00000000000"
        })
        @DisplayName("AUTH-002: should reject CPF with all same digits")
        void shouldRejectCpfWithAllSameDigits(String cpf) {
            assertThat(validator.isValid(cpf)).isFalse();
        }

        @Test
        @DisplayName("AUTH-002: should reject CPF with wrong first check digit")
        void shouldRejectCpfWithWrongFirstCheckDigit() {
            assertThat(validator.isValid("52998224726")).isFalse();
        }

        @Test
        @DisplayName("AUTH-002: should reject CPF with wrong second check digit")
        void shouldRejectCpfWithWrongSecondCheckDigit() {
            assertThat(validator.isValid("52998224735")).isFalse();
        }

        @Test
        @DisplayName("AUTH-002: should reject CPF with less than 11 digits")
        void shouldRejectCpfWithLessThan11Digits() {
            assertThat(validator.isValid("5299822472")).isFalse();
        }

        @Test
        @DisplayName("AUTH-002: should reject CPF with more than 11 digits")
        void shouldRejectCpfWithMoreThan11Digits() {
            assertThat(validator.isValid("529982247251")).isFalse();
        }

        @Test
        @DisplayName("AUTH-002: should reject null CPF")
        void shouldRejectNullCpf() {
            assertThat(validator.isValid(null)).isFalse();
        }

        @Test
        @DisplayName("AUTH-002: should reject empty CPF")
        void shouldRejectEmptyCpf() {
            assertThat(validator.isValid("")).isFalse();
        }

        @Test
        @DisplayName("AUTH-002: should reject CPF with only letters")
        void shouldRejectCpfWithOnlyLetters() {
            assertThat(validator.isValid("abcdefghijk")).isFalse();
        }

        @Test
        @DisplayName("AUTH-002: should reject CPF with mixed valid formatting but wrong digits")
        void shouldRejectCpfWithMixedFormatting() {
            assertThat(validator.isValid("529.982.247-26")).isFalse();
        }
    }
}
