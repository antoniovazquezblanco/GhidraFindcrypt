package findcrypt;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.List;

import org.junit.jupiter.api.Test;

class SignatureMatcherTest {

	private static final CryptSignature ALPHA = new CryptSignature("ALPHA", "A1A2A3A4A5A6");
	/** Shares its first four bytes with ALPHA. */
	private static final CryptSignature ALPHA_LONG = new CryptSignature("ALPHA_LONG", "A1A2A3A4A5A6A7A8");
	private static final CryptSignature HIGH = new CryptSignature("HIGH", "FF80FF807F00");
	private static final CryptSignature REPEAT = new CryptSignature("REPEAT", "5A5A5A5A");
	/** Starts with a run of zeros, like a CRC table whose first entry is 0. */
	private static final CryptSignature ZERO_START = new CryptSignature("ZERO_START", "0000000096300777");
	/** Starts with a run of 0xFF and only varies at the very end, like the secp256k1 prime. */
	private static final CryptSignature FF_START = new CryptSignature("FF_START", "FFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F");
	/** Holds ALPHA at offset 2 and has no more varied bytes before it. */
	private static final CryptSignature OUTER = new CryptSignature("OUTER", "A1A1A1A2A3A4A5A60000");

	private static byte[] bytes(String hex) {
		return HexFormat.of().parseHex(hex.replace(" ", ""));
	}

	/** Returns the matches as "NAME@offset" strings, in the order reported. */
	private static List<String> match(SignatureMatcher matcher, byte[] data, int length,
			int startLimit) {
		List<String> matches = new ArrayList<>();
		matcher.match(data, length, startLimit,
			(signature, offset) -> matches.add(signature.getName() + "@" + offset));
		return matches;
	}

	private static List<String> match(SignatureMatcher matcher, byte[] data) {
		return match(matcher, data, data.length, data.length);
	}

	@Test
	void findsSignatureAtStartMiddleAndEnd() {
		SignatureMatcher matcher = new SignatureMatcher(List.of(ALPHA));
		byte[] data = bytes("A1A2A3A4A5A6 0000 A1A2A3A4A5A6 00 A1A2A3A4A5A6");

		assertEquals(List.of("ALPHA@0", "ALPHA@8", "ALPHA@15"), match(matcher, data));
	}

	@Test
	void reportsEverySignatureSharingAPrefix() {
		SignatureMatcher matcher = new SignatureMatcher(List.of(ALPHA, ALPHA_LONG));
		byte[] data = bytes("00 A1A2A3A4A5A6A7A8 00");

		assertEquals(List.of("ALPHA@1", "ALPHA_LONG@1"), match(matcher, data));
	}

	@Test
	void ignoresAPrefixThatDoesNotContinue() {
		SignatureMatcher matcher = new SignatureMatcher(List.of(ALPHA, ALPHA_LONG));
		byte[] data = bytes("A1A2A3A4 FFFF A1A2A3A4A5 00");

		assertTrue(match(matcher, data).isEmpty());
	}

	@Test
	void findsOverlappingOccurrences() {
		SignatureMatcher matcher = new SignatureMatcher(List.of(REPEAT));
		byte[] data = bytes("5A5A5A5A5A5A");

		assertEquals(List.of("REPEAT@0", "REPEAT@1", "REPEAT@2"), match(matcher, data));
	}

	@Test
	void handlesBytesWithTheHighBitSet() {
		SignatureMatcher matcher = new SignatureMatcher(List.of(HIGH));
		byte[] data = bytes("7F FF80FF807F00 80");

		assertEquals(List.of("HIGH@1"), match(matcher, data));
	}

	@Test
	void doesNotReportMatchesStartingAtOrAfterTheStartLimit() {
		SignatureMatcher matcher = new SignatureMatcher(List.of(ALPHA));
		byte[] data = bytes("0000 A1A2A3A4A5A6 0000");

		assertEquals(List.of("ALPHA@2"), match(matcher, data, data.length, 3));
		assertTrue(match(matcher, data, data.length, 2).isEmpty());
	}

	@Test
	void doesNotReportASignatureCutOffByTheLength() {
		SignatureMatcher matcher = new SignatureMatcher(List.of(ALPHA));
		byte[] data = bytes("0000 A1A2A3A4A5A6 0000");

		assertEquals(List.of("ALPHA@2"), match(matcher, data, 8, data.length));
		assertTrue(match(matcher, data, 7, data.length).isEmpty());
	}

	@Test
	void copesWithBuffersShorterThanThePrefix() {
		SignatureMatcher matcher = new SignatureMatcher(List.of(ALPHA));

		assertTrue(match(matcher, new byte[0]).isEmpty());
		assertTrue(match(matcher, bytes("A1A2A3")).isEmpty());
	}

	@Test
	void findsSignaturesThatStartWithARunOfOneValue() {
		SignatureMatcher matcher = new SignatureMatcher(List.of(ZERO_START, FF_START));
		byte[] data = bytes("0000000000 00000000 96300777 FFFF FFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F 00");

		assertEquals(List.of("ZERO_START@5", "FF_START@15"), match(matcher, data));
	}

	@Test
	void anchorsOnTheMostVariedBytesOfASignature() {
		assertEquals(0, SignatureMatcher.chooseAnchor(bytes("01020304 00000000")));
		// 00 00 00 96 has two values, 00 96 30 07 has four
		assertEquals(3, SignatureMatcher.chooseAnchor(bytes("00000000 96300777")));
		assertEquals(11, SignatureMatcher.chooseAnchor(bytes("FFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F")));
		// Nothing better than the start when every window is equally plain
		assertEquals(0, SignatureMatcher.chooseAnchor(bytes("5A5A5A5A5A5A")));
	}

	@Test
	void doesNotCompareSignaturesAgainstPadding() {
		// Counts comparisons indirectly: a signature whose anchor is found is compared
		// in full, so padding must never contain the anchor of either signature.
		byte[] zeros = new byte[64];
		byte[] ones = new byte[64];
		Arrays.fill(ones, (byte) 0xFF);
		for (CryptSignature signature : List.of(ZERO_START, FF_START)) {
			byte[] bytes = signature.getBytes();
			int offset = SignatureMatcher.chooseAnchor(bytes);
			byte[] anchor = Arrays.copyOfRange(bytes, offset, offset + 4);
			assertTrue(indexOf(zeros, anchor) < 0, signature.getName() + " is anchored on zeros");
			assertTrue(indexOf(ones, anchor) < 0, signature.getName() + " is anchored on 0xFF");
		}
	}

	@Test
	void reportsMatchesInOffsetOrderWhateverTheirAnchors() {
		// OUTER starts two bytes before the ALPHA it contains, but both are anchored
		// on the same four bytes, so they are met together and ALPHA is tried first.
		SignatureMatcher matcher = new SignatureMatcher(List.of(ALPHA, OUTER));
		assertEquals(2, SignatureMatcher.chooseAnchor(OUTER.getBytes()));

		assertEquals(List.of("OUTER@0", "ALPHA@2"), match(matcher, OUTER.getBytes()));
	}

	@Test
	void appliesTheStartLimitToWhereASignatureStartsNotToItsAnchor() {
		SignatureMatcher matcher = new SignatureMatcher(List.of(FF_START));
		byte[] data = bytes("0000 FFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F 0000");

		// Starts at 2, anchored at 13: reported as long as the start is below the limit
		assertEquals(List.of("FF_START@2"), match(matcher, data, data.length, 3));
		assertTrue(match(matcher, data, data.length, 2).isEmpty());
	}

	private static int indexOf(byte[] data, byte[] pattern) {
		for (int i = 0; i + pattern.length <= data.length; i++) {
			if (Arrays.equals(data, i, i + pattern.length, pattern, 0, pattern.length)) {
				return i;
			}
		}
		return -1;
	}

	@Test
	void reportsTheLongestSignatureLength() {
		assertEquals(8, new SignatureMatcher(List.of(ALPHA, ALPHA_LONG, REPEAT)).getMaxLength());
		assertEquals(0, new SignatureMatcher(List.of()).getMaxLength());
		assertTrue(new SignatureMatcher(List.of()).isEmpty());
	}
}
