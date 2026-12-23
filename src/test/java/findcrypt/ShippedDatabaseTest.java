package findcrypt;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.Reader;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.HashMap;
import java.util.HexFormat;
import java.util.LinkedHashSet;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import ghidra.program.database.ProgramBuilder;
import ghidra.program.model.address.Address;
import ghidra.program.model.lang.Endian;
import ghidra.program.model.listing.Program;
import ghidra.util.task.TaskMonitor;

/**
 * Searches for the constants that are actually shipped, in little-endian and
 * big-endian programs.
 */
class ShippedDatabaseTest {

	private static final long BASE = 0x100000;
	private static final int BLOCK_SIZE = 0x80000;

	private static CryptDatabase database;

	private ProgramBuilder builder;

	@BeforeAll
	static void loadDatabase() throws Exception {
		GhidraTestSupport.initializeGhidra();
		database = new CryptDatabase();
		try (Reader reader = Files.newBufferedReader(Path.of("data", "database.json"))) {
			database.parse(reader);
		}
	}

	@AfterEach
	void disposeProgram() {
		if (builder != null) {
			builder.dispose();
		}
	}

	private Program programWithBlock(String language) throws Exception {
		builder = new ProgramBuilder("test", language);
		builder.createMemory("rom", Long.toHexString(BASE), BLOCK_SIZE);
		return builder.getProgram();
	}

	private static CryptConstant constant(String name) {
		return database.getConstants()
				.stream()
				.filter(c -> c.getName().equals(name))
				.findFirst()
				.orElseThrow(() -> new AssertionError("no shipped constant named " + name));
	}

	/** @return the constant as a little-endian compiler lays it out */
	private static byte[] littleEndian(String name) {
		return constant(name).getSignature(Endian.LITTLE).getBytes();
	}

	/**
	 * @return the constant as a big-endian compiler lays it out, worked out here
	 *         and not by the code under test
	 */
	private static byte[] bigEndian(String name) {
		byte[] bytes = littleEndian(name);
		int size = constant(name).getElementSize();
		byte[] swapped = new byte[bytes.length];
		for (int i = 0; i < bytes.length; i++) {
			int element = i - (i % size);
			swapped[i] = bytes[element + size - 1 - (i % size)];
		}
		return swapped;
	}

	/**
	 * @return for example "AES_Encryption_SBox@00100400", or
	 *         "SHA256_K[big]@00100400" for a constant found in one of two byte
	 *         orders
	 */
	private static String describe(CryptSignature signature, Address address) {
		String order = signature.getByteOrder() == null ? "" : "[" + signature.getByteOrder() + "]";
		return signature.getName() + order + "@" + address;
	}

	/** @return every finding in the program, as {@link #describe} writes them */
	private static Set<String> search(Program program) throws Exception {
		SignatureSearcher searcher = new SignatureSearcher(database.getSignatures());
		Set<String> found = new TreeSet<>();
		for (Finding finding : searcher.search(program, program.getMemory(), TaskMonitor.DUMMY)) {
			found.add(describe(finding.signature(), finding.address()));
		}
		return found;
	}

	@Test
	void findsEveryShippedSignatureWhereItIsPlaced() throws Exception {
		Program program = programWithBlock(ProgramBuilder._X86);
		Set<String> expected = new LinkedHashSet<>();
		long offset = BASE + 0x10;
		for (CryptSignature signature : database.getSignatures()) {
			builder.setBytes(Long.toHexString(offset), signature.getBytes());
			expected.add(describe(signature, builder.addr(offset)));
			// An odd gap, so that constants land on every alignment
			offset += signature.getBytes().length + 37;
		}
		assertTrue(offset < BASE + BLOCK_SIZE, "the test block is too small for the database");

		Set<String> found = search(program);

		Set<String> missing = new LinkedHashSet<>(expected);
		missing.removeAll(found);
		assertEquals(Set.of(), missing, "signatures not found where they were placed");
	}

	@Test
	void findsByteTableInLittleEndianProgram() throws Exception {
		Program program = programWithBlock(ProgramBuilder._X86);
		builder.setBytes("0x100400", littleEndian("AES_Encryption_SBox"));

		assertEquals(Set.of("AES_Encryption_SBox@00100400"), search(program));
	}

	@Test
	void findsByteTableInBigEndianProgram() throws Exception {
		Program program = programWithBlock(ProgramBuilder._PPC_32);
		builder.setBytes("0x100400", littleEndian("AES_Encryption_SBox"));

		assertEquals(Set.of("AES_Encryption_SBox@00100400"), search(program));
	}

	@Test
	void findsWordTableInLittleEndianProgram() throws Exception {
		Program program = programWithBlock(ProgramBuilder._X86);
		builder.setBytes("0x100400", littleEndian("SHA256_K"));

		// SHACAL-2 uses the same round constants as SHA-256
		assertEquals(Set.of("SHA256_K[little]@00100400", "SHACAL2_K[little]@00100400"),
			search(program));
	}

	@Test
	void findsWordTableInBigEndianProgram() throws Exception {
		Program program = programWithBlock(ProgramBuilder._PPC_32);
		builder.setBytes("0x100400", bigEndian("SHA256_K"));

		assertEquals(Set.of("SHA256_K[big]@00100400", "SHACAL2_K[big]@00100400"),
			search(program));
	}

	@Test
	void findsDoubleWordTableInBigEndianProgram() throws Exception {
		Program program = programWithBlock(ProgramBuilder._PPC_32);
		// 64-bit round constants are swapped eight bytes at a time
		builder.setBytes("0x100400", bigEndian("SHA512_K"));

		assertEquals(Set.of("SHA512_K[big]@00100400"), search(program));
	}

	@Test
	void findsBigEndianWordTableInLittleEndianProgram() throws Exception {
		// Code that reads its tables byte by byte keeps them big-endian on any machine
		Program program = programWithBlock(ProgramBuilder._X86);
		builder.setBytes("0x100400", bigEndian("SHA256_K"));

		assertEquals(Set.of("SHA256_K[big]@00100400", "SHACAL2_K[big]@00100400"),
			search(program));
	}

	@Test
	void findsLittleEndianWordTableInBigEndianProgram() throws Exception {
		Program program = programWithBlock(ProgramBuilder._PPC_32);
		builder.setBytes("0x100400", littleEndian("SHA256_K"));

		assertEquals(Set.of("SHA256_K[little]@00100400", "SHACAL2_K[little]@00100400"),
			search(program));
	}

	@Test
	void findsCrc32NibbleTableInBigEndianProgram() throws Exception {
		// The case reported in #78: the sixteen-entry table, in a big-endian game
		Program program = programWithBlock(ProgramBuilder._PPC_32);
		builder.setBytes("0x100400", bigEndian("CRC32_nibble_tab"));

		assertEquals(Set.of("CRC32_nibble_tab[big]@00100400"), search(program));
	}

	@Test
	void findsBothCrc32TablesWithoutConfusingThem() throws Exception {
		// The nibble table is every sixteenth entry of the byte table, so neither
		// is a piece of the other
		Program program = programWithBlock(ProgramBuilder._X86);
		builder.setBytes("0x100400", littleEndian("CRC32_m_tab"));
		builder.setBytes("0x101000", littleEndian("CRC32_nibble_tab"));

		assertEquals(Set.of("CRC32_m_tab[little]@00100400", "CRC32_nibble_tab[little]@00101000"),
			search(program));
	}

	@Test
	void findsTheCrcTablesTogetherWithoutConfusingThem() throws Exception {
		// Four polynomials in five tables, two of them for the same polynomial 0x1021
		// with the bits taken in opposite orders. Each must be reported once and as itself.
		Program program = programWithBlock(ProgramBuilder._X86);
		builder.setBytes("0x100400", littleEndian("CRC8_J1850_tab"));
		builder.setBytes("0x100800", littleEndian("CRC16_XMODEM_tab"));
		builder.setBytes("0x100C00", littleEndian("CRC16_KERMIT_tab"));
		builder.setBytes("0x101000", littleEndian("CRC16_ARC_tab"));
		builder.setBytes("0x101400", littleEndian("CRC32_m_tab"));

		// A table of single bytes has no byte order to report
		assertEquals(Set.of("CRC8_J1850_tab@00100400", "CRC16_XMODEM_tab[little]@00100800",
			"CRC16_KERMIT_tab[little]@00100c00", "CRC16_ARC_tab[little]@00101000",
			"CRC32_m_tab[little]@00101400"), search(program));
	}

	@Test
	void findsTheCrcTablesTogetherInBigEndianProgram() throws Exception {
		Program program = programWithBlock(ProgramBuilder._PPC_32);
		builder.setBytes("0x100400", bigEndian("CRC8_J1850_tab"));
		builder.setBytes("0x100800", bigEndian("CRC16_XMODEM_tab"));
		builder.setBytes("0x100C00", bigEndian("CRC16_KERMIT_tab"));
		builder.setBytes("0x101000", bigEndian("CRC16_ARC_tab"));
		builder.setBytes("0x101400", bigEndian("CRC32_m_tab"));

		assertEquals(Set.of("CRC8_J1850_tab@00100400", "CRC16_XMODEM_tab[big]@00100800",
			"CRC16_KERMIT_tab[big]@00100c00", "CRC16_ARC_tab[big]@00101000",
			"CRC32_m_tab[big]@00101400"), search(program));
	}

	@Test
	void reportsWordTableThatReadsTheSameBothWaysOnce() throws Exception {
		Program program = programWithBlock(ProgramBuilder._X86);
		// Every word of this table repeats one byte four times
		builder.setBytes("0x100400", littleEndian("Rijndael_Te4"));

		assertEquals(Set.of("Rijndael_Te4@00100400"), search(program));
	}

	@Test
	void noTwoConstantsShareALayoutUnlessKnown() {
		Map<String, Set<String>> namesByLayout = new HashMap<>();
		for (CryptSignature signature : database.getSignatures()) {
			namesByLayout
					.computeIfAbsent(HexFormat.of().formatHex(signature.getBytes()),
						k -> new TreeSet<>())
					.add(signature.getName());
		}
		for (Set<String> names : namesByLayout.values()) {
			if (names.size() > 1) {
				// The little-endian layout of one constant must not be the big-endian
				// layout of another: a match could then not be told apart.
				assertTrue(DatabaseFileTest.KNOWN_IDENTICAL.contains(names),
					"constants with a layout in common: " + names);
			}
		}
	}
}
