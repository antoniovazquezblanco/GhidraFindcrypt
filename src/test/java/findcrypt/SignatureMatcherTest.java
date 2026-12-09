package findcrypt;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.ArrayList;
import java.util.HexFormat;
import java.util.List;

import org.junit.jupiter.api.Test;

class SignatureMatcherTest {

	private static final CryptSignature ALPHA = new CryptSignature("ALPHA", "A1A2A3A4A5A6");
	/** Shares its first four bytes with ALPHA. */
	private static final CryptSignature ALPHA_LONG = new CryptSignature("ALPHA_LONG", "A1A2A3A4A5A6A7A8");
	private static final CryptSignature HIGH = new CryptSignature("HIGH", "FF80FF807F00");
	private static final CryptSignature REPEAT = new CryptSignature("REPEAT", "5A5A5A5A");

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
	void reportsTheLongestSignatureLength() {
		assertEquals(8, new SignatureMatcher(List.of(ALPHA, ALPHA_LONG, REPEAT)).getMaxLength());
		assertEquals(0, new SignatureMatcher(List.of()).getMaxLength());
		assertTrue(new SignatureMatcher(List.of()).isEmpty());
	}
}
