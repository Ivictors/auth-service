package com.empreendedorismo.authservice.validator;

import java.util.stream.IntStream;
import org.springframework.stereotype.Component;

@Component
public class CpfValidator {

    public boolean isValid(String cpf) {
        if (cpf == null) {
            return false;
        }
        String digits = cpf.replaceAll("[^0-9]", "");
        if (digits.length() != 11 || digits.chars().distinct().count() == 1) {
            return false;
        }

        if (!checkDigit(digits, 9, IntStream.range(0, 9).map(i -> 10 - i))) {
            return false;
        }
        return checkDigit(digits, 10, IntStream.range(0, 10).map(i -> 11 - i));
    }

    private boolean checkDigit(String digits, int pos, IntStream weights) {
        int[] w = weights.toArray();
        int sum = 0;
        for (int i = 0; i < w.length; i++) {
            sum += Character.getNumericValue(digits.charAt(i)) * w[i];
        }
        int remainder = (sum * 10) % 11;
        int expected = remainder == 10 ? 0 : remainder;
        return expected == Character.getNumericValue(digits.charAt(pos));
    }
}
