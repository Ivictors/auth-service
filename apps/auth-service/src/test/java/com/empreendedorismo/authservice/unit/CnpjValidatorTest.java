package com.empreendedorismo.authservice.unit;

import static org.assertj.core.api.Assertions.assertThat;

import com.empreendedorismo.authservice.validator.CnpjValidator;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

@DisplayName("AUTH-003/AUTH-004: CNPJ Validator")
class CnpjValidatorTest {

    private final CnpjValidator validator = new CnpjValidator();

    @Nested
    @DisplayName("Valid CNPJs")
    class ValidCnpjs {

        @Test
        @DisplayName("AUTH-003: should validate CNPJ with correct check digits")
        void shouldValidateCnpjWithCorrectCheckDigits() {
            String validCnpj = "11222333000181";

            boolean result = validator.isValid(validCnpj);

            assertThat(result).isTrue();
        }

        @Test
        @DisplayName("AUTH-003: should validate CNPJ ignoring formatting")
        void shouldValidateCnpjIgnoringFormatting() {
            String formattedCnpj = "11.222.333/0001-81";

            boolean result = validator.isValid(formattedCnpj);

            assertThat(result).isTrue();
        }

        @Test
        @DisplayName("AUTH-003: should validate another known valid CNPJ")
        void shouldValidateAnotherValidCnpj() {
            String anotherValidCnpj = "26644868000118";

            boolean result = validator.isValid(anotherValidCnpj);

            assertThat(result).isTrue();
        }
    }

    @Nested
    @DisplayName("Invalid CNPJs")
    class InvalidCnpjs {

        @ParameterizedTest(name = "should reject CNPJ with all same digits: {0}")
        @ValueSource(
                strings = {
                    "11111111111111",
                    "22222222222222",
                    "33333333333333",
                    "44444444444444",
                    "55555555555555",
                    "66666666666666",
                    "77777777777777",
                    "88888888888888",
                    "99999999999999",
                    "00000000000000"
                })
        @DisplayName("AUTH-004: should reject CNPJ with all same digits")
        void shouldRejectCnpjWithAllSameDigits(String cnpj) {

            boolean result = validator.isValid(cnpj);

            assertThat(result).isFalse();
        }

        @Test
        @DisplayName("AUTH-004: should reject CNPJ with wrong first check digit")
        void shouldRejectCnpjWithWrongFirstCheckDigit() {
            String cnpjWithWrongFirstDigit = "11222333000171";

            boolean result = validator.isValid(cnpjWithWrongFirstDigit);

            assertThat(result).isFalse();
        }

        @Test
        @DisplayName("AUTH-004: should reject CNPJ with wrong second check digit")
        void shouldRejectCnpjWithWrongSecondCheckDigit() {
            String cnpjWithWrongSecondDigit = "11222333000182";

            boolean result = validator.isValid(cnpjWithWrongSecondDigit);

            assertThat(result).isFalse();
        }

        @Test
        @DisplayName("AUTH-004: should reject CNPJ with less than 14 digits")
        void shouldRejectCnpjWithLessThan14Digits() {
            String shortCnpj = "1122233300018";

            boolean result = validator.isValid(shortCnpj);

            assertThat(result).isFalse();
        }

        @Test
        @DisplayName("AUTH-004: should reject CNPJ with more than 14 digits")
        void shouldRejectCnpjWithMoreThan14Digits() {
            String longCnpj = "112223330001811";

            boolean result = validator.isValid(longCnpj);

            assertThat(result).isFalse();
        }

        @Test
        @DisplayName("AUTH-004: should reject null CNPJ")
        void shouldRejectNullCnpj() {
            String nullCnpj = null;

            boolean result = validator.isValid(nullCnpj);

            assertThat(result).isFalse();
        }

        @Test
        @DisplayName("AUTH-004: should reject empty CNPJ")
        void shouldRejectEmptyCnpj() {
            String emptyCnpj = "";

            boolean result = validator.isValid(emptyCnpj);

            assertThat(result).isFalse();
        }

        @Test
        @DisplayName("AUTH-004: should reject CNPJ with only letters")
        void shouldRejectCnpjWithOnlyLetters() {
            String lettersOnlyCnpj = "abcdefghijklmn";

            boolean result = validator.isValid(lettersOnlyCnpj);

            assertThat(result).isFalse();
        }
    }
}
