package com.empreendedorismo.authservice.unit;

import static org.assertj.core.api.Assertions.assertThat;

import com.empreendedorismo.authservice.validator.CpfValidator;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

@DisplayName("AUTH-001/AUTH-002: CPF Validator")
class CpfValidatorTest {

    private final CpfValidator validator = new CpfValidator();

    @Nested
    @DisplayName("Valid CPFs")
    class ValidCpfs {

        @Test
        @DisplayName("AUTH-001: should validate CPF with correct check digits")
        void shouldValidateCpfWithCorrectCheckDigits() {
            String validCpf = "52998224725";

            boolean result = validator.isValid(validCpf);

            assertThat(result).isTrue();
        }

        @Test
        @DisplayName("AUTH-001: should validate CPF ignoring formatting")
        void shouldValidateCpfIgnoringFormatting() {
            String formattedCpf = "529.982.247-25";

            boolean result = validator.isValid(formattedCpf);

            assertThat(result).isTrue();
        }

        @Test
        @DisplayName("AUTH-001: should validate another known valid CPF")
        void shouldValidateAnotherKnownValidCpf() {
            String anotherValidCpf = "26344685042";

            boolean result = validator.isValid(anotherValidCpf);

            assertThat(result).isTrue();
        }
    }

    @Nested
    @DisplayName("Invalid CPFs")
    class InvalidCpfs {

        @ParameterizedTest(name = "should reject CPF with all same digits: {0}")
        @ValueSource(
                strings = {
                    "11111111111",
                    "22222222222",
                    "33333333333",
                    "44444444444",
                    "55555555555",
                    "66666666666",
                    "77777777777",
                    "88888888888",
                    "99999999999",
                    "00000000000"
                })
        @DisplayName("AUTH-002: should reject CPF with all same digits")
        void shouldRejectCpfWithAllSameDigits(String cpf) {

            boolean result = validator.isValid(cpf);

            assertThat(result).isFalse();
        }

        @Test
        @DisplayName("AUTH-002: should reject CPF with wrong first check digit")
        void shouldRejectCpfWithWrongFirstCheckDigit() {
            String cpfWithWrongFirstDigit = "52998224726";

            boolean result = validator.isValid(cpfWithWrongFirstDigit);

            assertThat(result).isFalse();
        }

        @Test
        @DisplayName("AUTH-002: should reject CPF with wrong second check digit")
        void shouldRejectCpfWithWrongSecondCheckDigit() {
            String cpfWithWrongSecondDigit = "52998224735";

            boolean result = validator.isValid(cpfWithWrongSecondDigit);

            assertThat(result).isFalse();
        }

        @Test
        @DisplayName("AUTH-002: should reject CPF with less than 11 digits")
        void shouldRejectCpfWithLessThan11Digits() {
            String shortCpf = "5299822472";

            boolean result = validator.isValid(shortCpf);

            assertThat(result).isFalse();
        }

        @Test
        @DisplayName("AUTH-002: should reject CPF with more than 11 digits")
        void shouldRejectCpfWithMoreThan11Digits() {
            String longCpf = "529982247251";

            boolean result = validator.isValid(longCpf);

            assertThat(result).isFalse();
        }

        @Test
        @DisplayName("AUTH-002: should reject null CPF")
        void shouldRejectNullCpf() {
            String nullCpf = null;

            boolean result = validator.isValid(nullCpf);

            assertThat(result).isFalse();
        }

        @Test
        @DisplayName("AUTH-002: should reject empty CPF")
        void shouldRejectEmptyCpf() {
            String emptyCpf = "";

            boolean result = validator.isValid(emptyCpf);

            assertThat(result).isFalse();
        }

        @Test
        @DisplayName("AUTH-002: should reject CPF with only letters")
        void shouldRejectCpfWithOnlyLetters() {
            String lettersOnlyCpf = "abcdefghijk";

            boolean result = validator.isValid(lettersOnlyCpf);

            assertThat(result).isFalse();
        }

        @Test
        @DisplayName("AUTH-002: should reject CPF with mixed valid formatting but wrong digits")
        void shouldRejectCpfWithMixedFormatting() {
            String formattedInvalidCpf = "529.982.247-26";

            boolean result = validator.isValid(formattedInvalidCpf);

            assertThat(result).isFalse();
        }
    }
}
