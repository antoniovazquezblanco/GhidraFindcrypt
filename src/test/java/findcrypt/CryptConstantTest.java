package findcrypt;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.List;

import org.junit.jupiter.api.Test;

import ghidra.program.model.lang.Endian;

class CryptConstantTest {

	/** The same eight bytes, read as bytes, as two 32-bit words and as one 64-bit word. */
	private static final String HEX = "0102030405060708";

	private static final byte[] AS_STORED = { 1, 2, 3, 4, 5, 6, 7, 8 };

	@Test
	void byteConstantHasASingleLayout() {
		CryptConstant bytes = new CryptConstant("BYTES", HEX);

		List<CryptSignature> signatures = bytes.getSignatures();

		assertEquals(1, signatures.size());
		assertArrayEquals(AS_STORED, signatures.get(0).getBytes());
		assertNull(signatures.get(0).getByteOrder());
	}

	@Test
	void byteConstantLooksTheSameInEitherByteOrder() {
		CryptConstant bytes = new CryptConstant("BYTES", HEX);

		assertArrayEquals(AS_STORED, bytes.getSignature(Endian.LITTLE).getBytes());
		assertArrayEquals(AS_STORED, bytes.getSignature(Endian.BIG).getBytes());
		assertNull(bytes.getSignature(Endian.BIG).getByteOrder());
	}

	@Test
	void wordConstantHasALayoutForEachByteOrder() {
		CryptConstant words = new CryptConstant("WORDS", HEX, 4);

		List<CryptSignature> signatures = words.getSignatures();

		assertEquals(2, signatures.size());
		assertEquals(Endian.LITTLE, signatures.get(0).getByteOrder());
		assertArrayEquals(AS_STORED, signatures.get(0).getBytes());
		assertEquals(Endian.BIG, signatures.get(1).getByteOrder());
		assertArrayEquals(new byte[] { 4, 3, 2, 1, 8, 7, 6, 5 }, signatures.get(1).getBytes());
	}

	@Test
	void elementsOfEverySupportedSizeAreSwappedWhole() {
		assertArrayEquals(new byte[] { 2, 1, 4, 3, 6, 5, 8, 7 },
			new CryptConstant("W16", HEX, 2).getSignature(Endian.BIG).getBytes());
		assertArrayEquals(new byte[] { 4, 3, 2, 1, 8, 7, 6, 5 },
			new CryptConstant("W32", HEX, 4).getSignature(Endian.BIG).getBytes());
		assertArrayEquals(new byte[] { 8, 7, 6, 5, 4, 3, 2, 1 },
			new CryptConstant("W64", HEX, 8).getSignature(Endian.BIG).getBytes());
	}

	@Test
	void wordConstantThatReadsTheSameBothWaysHasASingleLayout() {
		// Like the last AES tables, whose words repeat one byte four times
		CryptConstant symmetric = new CryptConstant("SYMMETRIC", "636363637C7C7C7C", 4);

		List<CryptSignature> signatures = symmetric.getSignatures();

		assertEquals(1, signatures.size());
		assertNull(signatures.get(0).getByteOrder());
	}

	@Test
	void signaturesKnowTheirConstant() {
		CryptConstant words = new CryptConstant("WORDS", HEX, 4);

		for (CryptSignature signature : words.getSignatures()) {
			assertSame(words, signature.getConstant());
			assertEquals("WORDS", signature.getName());
		}
		assertEquals(4, words.getElementSize());
		assertEquals(8, words.getLength());
	}

	@Test
	void rejectsUnsupportedElementSizes() {
		for (int size : new int[] { -4, 0, 3, 16 }) {
			IllegalArgumentException e = assertThrows(IllegalArgumentException.class,
				() -> new CryptConstant("BAD", HEX, size));
			assertTrue(e.getMessage().contains("element size"), e.getMessage());
		}
	}

	@Test
	void rejectsAConstantThatIsNotAWholeNumberOfElements() {
		IllegalArgumentException e = assertThrows(IllegalArgumentException.class,
			() -> new CryptConstant("RAGGED", "010203040506", 4));
		assertTrue(e.getMessage().contains("whole number"), e.getMessage());
	}

	@Test
	void rejectsAConstantThatIsTooShort() {
		IllegalArgumentException e = assertThrows(IllegalArgumentException.class,
			() -> new CryptConstant("SHORT", "0102", 2));
		assertTrue(e.getMessage().contains("too short"), e.getMessage());
	}

	@Test
	void rejectsBytesThatAreNotHex() {
		assertThrows(IllegalArgumentException.class, () -> new CryptConstant("BAD", "01020Z04"));
	}
}
