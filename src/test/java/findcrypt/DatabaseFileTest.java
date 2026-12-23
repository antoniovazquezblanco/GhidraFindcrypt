package findcrypt;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.io.Reader;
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
import java.util.stream.Stream;

import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.MethodSource;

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

	/** @return the entry with the given name */
	private static JsonObject entryOf(String name) {
		for (JsonObject entry : entries) {
			if (entry.get("name").getAsString().equals(name)) {
				return entry;
			}
		}
		throw new AssertionError("no entry named " + name);
	}

	/** @return the bytes of the entry with the given name */
	private static byte[] bytesOf(String name) {
		return HexFormat.of().parseHex(entryOf(name).get("hexBytes").getAsString());
	}

	/** @return the bytes of the entry with the given name, read as ASCII text */
	private static String textOf(String name) {
		return new String(bytesOf(name), StandardCharsets.US_ASCII);
	}

	/**
	 * A CRC lookup table the database lists, and what it takes to check it.
	 *
	 * @param name       the name of the entry
	 * @param width      the width of the CRC in bits: 8, 16 or 32
	 * @param polynomial the generator polynomial, written the usual way round
	 *                   (0x1021, not its reflection 0x8408)
	 * @param reflected  whether the CRC shifts bits out at the low end
	 * @param bits       how many bits of input one lookup handles: 8 for the
	 *                   usual 256-entry table, 4 for the 16-entry one
	 */
	record CrcTable(String name, int width, long polynomial, boolean reflected, int bits) {
		@Override
		public String toString() {
			return name;
		}
	}

	static final List<CrcTable> CRC_TABLES = List.of(
		// CRC-8/SAE-J1850
		new CrcTable("CRC8_J1850_tab", 8, 0x1D, false, 8),
		// CRC-16/XMODEM
		new CrcTable("CRC16_XMODEM_tab", 16, 0x1021, false, 8),
		// CRC-16/KERMIT, whose table CRC-16/X-25 shares. This is the "CCITT" CRC of PPP,
		// HDLC and the Linux kernel; the CCITT-FALSE one uses the XMODEM table
		new CrcTable("CRC16_KERMIT_tab", 16, 0x1021, true, 8),
		// CRC-16/ARC, whose table CRC-16/MODBUS and CRC-16/USB share
		new CrcTable("CRC16_ARC_tab", 16, 0x8005, true, 8),
		// CRC-32/ISO-HDLC, the CRC-32 of zlib, PNG and Ethernet
		new CrcTable("CRC32_m_tab", 32, 0x04C11DB7L, true, 8),
		new CrcTable("CRC32_nibble_tab", 32, 0x04C11DB7L, true, 4));

	static Stream<CrcTable> crcTables() {
		return CRC_TABLES.stream();
	}

	/** @return the value with its lowest {@code width} bits in the opposite order */
	private static long reflect(long value, int width) {
		return Long.reverse(value) >>> (Long.SIZE - width);
	}

	/**
	 * Works out a CRC lookup table from its parameters, the way the code that uses
	 * such a table was generated.
	 *
	 * @return the table as little-endian words as wide as the CRC
	 */
	private static byte[] generateTable(CrcTable crc) {
		int wordSize = crc.width() / Byte.SIZE;
		long mask = (1L << crc.width()) - 1;
		long topBit = 1L << (crc.width() - 1);
		long polynomial = crc.reflected() ? reflect(crc.polynomial(), crc.width()) : crc.polynomial();
		byte[] table = new byte[(1 << crc.bits()) * wordSize];
		for (int index = 0; index < (1 << crc.bits()); index++) {
			// A reflected CRC takes its input at the low end, the other kind at the high end
			long value = crc.reflected() ? index : (long) index << (crc.width() - crc.bits());
			for (int bit = 0; bit < crc.bits(); bit++) {
				if (crc.reflected()) {
					value = (value >>> 1) ^ ((value & 1) != 0 ? polynomial : 0);
				} else {
					value = ((value << 1) ^ ((value & topBit) != 0 ? polynomial : 0)) & mask;
				}
			}
			for (int i = 0; i < wordSize; i++) {
				table[index * wordSize + i] = (byte) (value >>> (Byte.SIZE * i));
			}
		}
		return table;
	}

	@Test
	void everyCrcEntryIsChecked() {
		// The tables above are listed by hand, so an entry added without being listed
		// would never be compared with anything.
		Set<String> listed = new TreeSet<>();
		for (CrcTable crc : CRC_TABLES) {
			listed.add(crc.name());
		}
		Set<String> inDatabase = new TreeSet<>();
		for (JsonObject entry : entries) {
			String name = entry.get("name").getAsString();
			if (name.startsWith("CRC")) {
				inDatabase.add(name);
			}
		}
		assertEquals(listed, inDatabase,
			"every database entry named CRC... must be described in CRC_TABLES");
	}

	@ParameterizedTest
	@MethodSource("crcTables")
	void crcTableMatchesItsPolynomial(CrcTable crc) {
		assertArrayEquals(generateTable(crc), bytesOf(crc.name()),
			() -> crc.name() + " is not the table of a " + crc.width() + "-bit CRC with the " +
				"polynomial 0x" + Long.toHexString(crc.polynomial()) +
				(crc.reflected() ? ", reflected" : "") + ", " + crc.bits() + " bits per lookup");
	}

	@ParameterizedTest
	@MethodSource("crcTables")
	void crcTableDeclaresTheWidthOfItsWords(CrcTable crc) {
		// The word length decides how the table is searched for in a program of the
		// other byte order, which the bytes alone do not show. A table of single
		// bytes declares none.
		JsonObject entry = entryOf(crc.name());
		int declared = entry.has("wordLength") ? entry.get("wordLength").getAsInt() : 0;
		int expected = crc.width() == Byte.SIZE ? 0 : crc.width() / Byte.SIZE;
		assertEquals(expected, declared, crc.name() + " is a table of " + crc.width() +
			"-bit values, so its wordLength should be " +
			(expected == 0 ? "left out" : String.valueOf(expected)));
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
