package findcrypt;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.io.Reader;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;

import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;

/**
 * Checks the shipped signature file itself, independently of the code that
 * loads it. These are the rules a new or edited entry has to respect.
 */
class DatabaseFileTest {

	private static final Path DATABASE = Path.of("data", "database.json");

	/** The shortest constant the file may contain, in bytes. */
	private static final int MIN_BYTES = 4;

	/** The word sizes, in bytes, that a constant may be declared to be made of. */
	private static final Set<Integer> WORD_LENGTHS = Set.of(2, 4, 8);

	/**
	 * Constants that really are shared by two algorithms and are therefore listed
	 * twice. Nothing else may share its bytes with another entry.
	 */
	static final Set<Set<String>> KNOWN_IDENTICAL = Set.of(
		Set.of("SHA256_K", "SHACAL2_K"),
		Set.of("Salsa_exp16k", "ChaChaInitStates_expanded16k"),
		Set.of("Salsa_exp32k", "ChaChaInitStates_expanded32k"));

	private static List<JsonObject> entries;

	@BeforeAll
	static void readDatabase() throws IOException {
		entries = new ArrayList<>();
		try (Reader reader = Files.newBufferedReader(DATABASE)) {
			JsonArray array = JsonParser.parseReader(reader).getAsJsonArray();
			for (JsonElement element : array) {
				entries.add(element.getAsJsonObject());
			}
		}
	}

	@Test
	void fileHasEntries() {
		assertFalse(entries.isEmpty(), "the database has no entries");
	}

	@Test
	void entriesHaveOnlyTheExpectedKeys() {
		for (JsonObject entry : entries) {
			Set<String> keys = new TreeSet<>(entry.keySet());
			// Optional: only constants made of multi-byte words declare it
			keys.remove("wordLength");
			assertEquals(Set.of("name", "hexBytes"), keys, "unexpected keys in " + entry);
		}
	}

	@Test
	void wordLengthsDivideTheirConstant() {
		for (JsonObject entry : entries) {
			if (!entry.has("wordLength")) {
				continue;
			}
			String name = entry.get("name").getAsString();
			int wordLength = entry.get("wordLength").getAsInt();
			int length = entry.get("hexBytes").getAsString().length() / 2;
			assertTrue(WORD_LENGTHS.contains(wordLength),
				name + ": wordLength must be one of " + WORD_LENGTHS + ", not " + wordLength);
			assertEquals(0, length % wordLength, name + ": " + length +
				" bytes is not a whole number of " + wordLength + "-byte words");
		}
	}

	@Test
	void namesAreUsableAsSymbolNames() {
		for (JsonObject entry : entries) {
			String name = entry.get("name").getAsString();
			assertTrue(name.matches("[A-Za-z0-9_]+"),
				"name must only use letters, digits and underscores: '" + name + "'");
		}
	}

	@Test
	void namesAreUnique() {
		Set<String> seen = new TreeSet<>();
		for (JsonObject entry : entries) {
			String name = entry.get("name").getAsString();
			assertTrue(seen.add(name), "duplicate name: " + name);
		}
	}

	@Test
	void hexBytesAreWellFormed() {
		for (JsonObject entry : entries) {
			String name = entry.get("name").getAsString();
			String hex = entry.get("hexBytes").getAsString();
			assertTrue(hex.matches("([0-9A-Fa-f]{2})+"),
				name + ": hexBytes must be a non-empty, even-length hex string");
		}
	}

	@Test
	void constantsAreNotTooShort() {
		for (JsonObject entry : entries) {
			String name = entry.get("name").getAsString();
			int length = entry.get("hexBytes").getAsString().length() / 2;
			assertTrue(length >= MIN_BYTES,
				name + ": " + length + " bytes is shorter than the minimum of " + MIN_BYTES);
		}
	}

	/** @return the bytes of the entry with the given name */
	private static byte[] bytesOf(String name) {
		for (JsonObject entry : entries) {
			if (entry.get("name").getAsString().equals(name)) {
				return HexFormat.of().parseHex(entry.get("hexBytes").getAsString());
			}
		}
		throw new AssertionError("no entry named " + name);
	}

	/** @return the bytes of the entry with the given name, read as ASCII text */
	private static String textOf(String name) {
		return new String(bytesOf(name), StandardCharsets.US_ASCII);
	}

	/**
	 * Works out a CRC-32 lookup table from the polynomial, the way the code that
	 * uses such a table was generated.
	 *
	 * @param bits how many bits of input the table handles per lookup: 8 for the
	 *             usual 256-entry table, 4 for the 16-entry one
	 * @return the table as little-endian 32-bit words
	 */
	private static byte[] crc32Table(int bits) {
		ByteBuffer table = ByteBuffer.allocate((1 << bits) * Integer.BYTES)
				.order(ByteOrder.LITTLE_ENDIAN);
		for (int index = 0; index < (1 << bits); index++) {
			int crc = index;
			for (int bit = 0; bit < bits; bit++) {
				// The reflected form of the polynomial 0x04C11DB7
				crc = (crc >>> 1) ^ ((crc & 1) != 0 ? 0xEDB88320 : 0);
			}
			table.putInt(crc);
		}
		return table.array();
	}

	@Test
	void crc32TablesMatchTheirPolynomial() {
		assertArrayEquals(crc32Table(8), bytesOf("CRC32_m_tab"));
		assertArrayEquals(crc32Table(4), bytesOf("CRC32_nibble_tab"));
	}

	@Test
	void salsaAndChaChaConstantsSpellTheirText() {
		// Both ciphers fill part of their initial state with one of two ASCII strings,
		// chosen by the key size. Being text, these entries can be checked by reading them.
		assertEquals("expand 32-byte k", textOf("Salsa_exp32k"));
		assertEquals("expand 32-byte k", textOf("ChaChaInitStates_expanded32k"));
		assertEquals("expand 16-byte k", textOf("Salsa_exp16k"));
		assertEquals("expand 16-byte k", textOf("ChaChaInitStates_expanded16k"));
	}

	@Test
	void noUnexpectedIdenticalConstants() {
		Map<String, Set<String>> namesByBytes = new HashMap<>();
		for (JsonObject entry : entries) {
			String hex = entry.get("hexBytes").getAsString().toUpperCase();
			namesByBytes.computeIfAbsent(hex, k -> new TreeSet<>())
					.add(entry.get("name").getAsString());
		}
		for (Set<String> names : namesByBytes.values()) {
			if (names.size() > 1) {
				assertTrue(KNOWN_IDENTICAL.contains(names),
					"entries with identical bytes: " + names);
			}
		}
	}
}
