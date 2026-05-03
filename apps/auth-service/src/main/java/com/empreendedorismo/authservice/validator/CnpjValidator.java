package com.empreendedorismo.authservice.validator;

import java.util.stream.IntStream;
import org.springframework.stereotype.Component;

@Component
public class CnpjValidator {

    private static final int[] FIRST_WEIGHTS = {5, 4, 3, 2, 9, 8, 7, 6, 5, 4, 3, 2};
    private static final int[] SECOND_WEIGHTS = {6, 5, 4, 3, 2, 9, 8, 7, 6, 5, 4, 3, 2};

    public boolean isValid(String cnpj) {
        if (cnpj == null) {
            return false;
        }
        String digits = cnpj.replaceAll("[^0-9]", "");
        if (digits.length() != 14 || digits.chars().distinct().count() == 1) {
            return false;
        }

        if (!checkDigit(digits, 12, IntStream.of(FIRST_WEIGHTS))) {
            return false;
        }
        return checkDigit(digits, 13, IntStream.of(SECOND_WEIGHTS));
    }

    private boolean checkDigit(String digits, int pos, IntStream weights) {
        int[] w = weights.toArray();
        int sum = 0;
        for (int i = 0; i < w.length; i++) {
            sum += Character.getNumericValue(digits.charAt(i)) * w[i];
        }
        int remainder = sum % 11;
        int expected = remainder < 2 ? 0 : 11 - remainder;
        return expected == Character.getNumericValue(digits.charAt(pos));
    }
}
