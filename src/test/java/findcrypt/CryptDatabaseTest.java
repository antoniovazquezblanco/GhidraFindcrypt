package findcrypt;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.io.Reader;
import java.io.StringReader;
import java.nio.file.Files;
import java.nio.file.Path;

import org.junit.jupiter.api.Test;

class CryptDatabaseTest {

	private static CryptDatabase parse(String json) throws IOException {
		CryptDatabase database = new CryptDatabase();
		database.parse(new StringReader(json));
		return database;
	}

	private static CryptDatabase parse(String json, boolean bigEndian) throws IOException {
		CryptDatabase database = new CryptDatabase(bigEndian);
		database.parse(new StringReader(json));
		return database;
	}

	private static byte[] bytesOf(CryptDatabase database, String name) {
		return database.getSignatures()
				.stream()
				.filter(signature -> signature.getName().equals(name))
				.findFirst()
				.orElseThrow()
				.getBytes();
	}

	/** One constant per word size, all with the same bytes as stored little-endian. */
	private static final String WORDS = """
		[
		  {"name": "BYTES", "hexBytes": "0102030405060708"},
		  {"name": "WORDS32", "wordLength": 4, "hexBytes": "0102030405060708"},
		  {"name": "WORDS64", "wordLength": 8, "hexBytes": "0102030405060708"}
		]
		""";

	private static String messageFor(String json) {
		return assertThrows(IOException.class, () -> parse(json)).getMessage();
	}

	@Test
	void parsesNamesAndBytes() throws IOException {
		CryptDatabase database = parse("""
			[
			  {"name": "FIRST", "hexBytes": "00017F80FF"},
			  {"name": "SECOND", "hexBytes": "deadbeef"}
			]
			""");

		assertEquals(2, database.getSignatures().size());
		CryptSignature first = database.getSignatures().get(0);
		assertEquals("FIRST", first.getName());
		assertArrayEquals(new byte[] { 0x00, 0x01, 0x7F, (byte) 0x80, (byte) 0xFF },
			first.getBytes());
		assertArrayEquals(new byte[] { (byte) 0xDE, (byte) 0xAD, (byte) 0xBE, (byte) 0xEF },
			database.getSignatures().get(1).getBytes());
	}

	@Test
	void keepsEveryConstantAsStoredForLittleEndianPrograms() throws IOException {
		CryptDatabase database = parse(WORDS, false);

		byte[] asStored = { 1, 2, 3, 4, 5, 6, 7, 8 };
		assertArrayEquals(asStored, bytesOf(database, "BYTES"));
		assertArrayEquals(asStored, bytesOf(database, "WORDS32"));
		assertArrayEquals(asStored, bytesOf(database, "WORDS64"));
	}

	@Test
	void swapsEachWordForBigEndianPrograms() throws IOException {
		CryptDatabase database = parse(WORDS, true);

		assertArrayEquals(new byte[] { 4, 3, 2, 1, 8, 7, 6, 5 }, bytesOf(database, "WORDS32"));
		assertArrayEquals(new byte[] { 8, 7, 6, 5, 4, 3, 2, 1 }, bytesOf(database, "WORDS64"));
	}

	@Test
	void leavesByteConstantsAloneForBigEndianPrograms() throws IOException {
		CryptDatabase database = parse(WORDS, true);

		assertArrayEquals(new byte[] { 1, 2, 3, 4, 5, 6, 7, 8 }, bytesOf(database, "BYTES"));
	}

	@Test
	void rejectsNonHexCharactersAndNamesTheEntry() {
		String message = messageFor("""
			[{"name": "GOOD", "hexBytes": "00112233"}, {"name": "BROKEN", "hexBytes": "0011ZZ33"}]
			""");
		assertTrue(message.contains("'BROKEN'"), message);
	}

	@Test
	void rejectsOddLengthHex() {
		String message = messageFor("""
			[{"name": "ODD", "hexBytes": "001122334"}]
			""");
		assertTrue(message.contains("'ODD'"), message);
	}

	@Test
	void rejectsConstantsThatAreTooShort() {
		String message = messageFor("""
			[{"name": "SHORT", "hexBytes": "001122"}]
			""");
		assertTrue(message.contains("'SHORT'"), message);
		assertTrue(message.contains("too short"), message);
	}

	@Test
	void rejectsWordLengthThatIsNotSupported() {
		String message = messageFor("""
			[{"name": "ODDWORDS", "wordLength": 3, "hexBytes": "010203040506"}]
			""");
		assertTrue(message.contains("'ODDWORDS'"), message);
		assertTrue(message.contains("element size"), message);
	}

	@Test
	void rejectsConstantThatIsNotAWholeNumberOfWords() {
		String message = messageFor("""
			[{"name": "RAGGED", "wordLength": 4, "hexBytes": "010203040506"}]
			""");
		assertTrue(message.contains("'RAGGED'"), message);
		assertTrue(message.contains("whole number"), message);
	}

	@Test
	void rejectsEntryWithoutName() {
		String message = messageFor("""
			[{"name": "GOOD", "hexBytes": "00112233"}, {"hexBytes": "00112233"}]
			""");
		assertTrue(message.contains("number 2"), message);
	}

	@Test
	void rejectsEntryWithoutBytes() {
		String message = messageFor("""
			[{"name": "NOBYTES"}]
			""");
		assertTrue(message.contains("'NOBYTES'"), message);
	}

	@Test
	void rejectsMalformedJson() {
		String message = messageFor("[{\"name\": \"X\", \"hexBytes\": ");
		assertTrue(message.contains("not valid JSON"), message);
	}

	@Test
	void rejectsEmptyInput() {
		String message = messageFor("");
		assertTrue(message.contains("empty"), message);
	}

	@Test
	void loadsTheShippedDatabase() throws IOException {
		CryptDatabase database = new CryptDatabase();
		try (Reader reader = Files.newBufferedReader(Path.of("data", "database.json"))) {
			database.parse(reader);
		}
		assertFalse(database.getSignatures().isEmpty());
	}
}
