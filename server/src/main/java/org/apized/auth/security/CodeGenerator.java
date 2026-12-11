package org.apized.auth.security;

import java.security.SecureRandom;

public class CodeGenerator {
  private static final SecureRandom RANDOM = new SecureRandom();
  public static String generateCode() {
    return generateCode(128);
  }

  public static String generateCode(int length) {
    char[] sample = "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789".toCharArray();
    char[] sequence = new char[length];
    for (int i = 0; i < sequence.length; i++) {
      sequence[i] = sample[RANDOM.nextInt(sample.length)];
    }

    return new String(sequence);
  }
}
