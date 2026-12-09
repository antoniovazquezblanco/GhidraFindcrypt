package findcrypt;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.Reader;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.LinkedHashSet;
import java.util.Set;
import java.util.TreeSet;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import ghidra.program.database.ProgramBuilder;
import ghidra.program.model.listing.Program;
import ghidra.util.task.TaskMonitor;

/**
 * Searches for the signatures that are actually shipped, in little-endian and
 * big-endian programs.
 */
class ShippedDatabaseTest {

	private static final long BASE = 0x100000;
	private static final int BLOCK_SIZE = 0x40000;

	/** The database as the analyzer loads it for a little-endian program. */
	private static CryptDatabase database;
	/** The database as the analyzer loads it for a big-endian program. */
	private static CryptDatabase bigEndianDatabase;

	private ProgramBuilder builder;

	@BeforeAll
	static void loadDatabase() throws Exception {
		GhidraTestSupport.initializeGhidra();
		database = load(false);
		bigEndianDatabase = load(true);
	}

	private static CryptDatabase load(boolean bigEndian) throws Exception {
		CryptDatabase loaded = new CryptDatabase(bigEndian);
		try (Reader reader = Files.newBufferedReader(Path.of("data", "database.json"))) {
			loaded.parse(reader);
		}
		return loaded;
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

	private static CryptSignature signature(String name) {
		return database.getSignatures()
				.stream()
				.filter(s -> s.getName().equals(name))
				.findFirst()
				.orElseThrow(() -> new AssertionError("no shipped signature named " + name));
	}

	/**
	 * Searches with the database the analyzer would load for the program.
	 *
	 * @return every finding in the program as "NAME@address"
	 */
	private static Set<String> search(Program program) throws Exception {
		CryptDatabase loaded = program.getLanguage().isBigEndian() ? bigEndianDatabase : database;
		SignatureSearcher searcher = new SignatureSearcher(loaded.getSignatures());
		Set<String> found = new TreeSet<>();
		for (Finding finding : searcher.search(program, program.getMemory(), TaskMonitor.DUMMY)) {
			found.add(finding.signature().getName() + "@" + finding.address());
		}
		return found;
	}

	/** Reverses the bytes of every word, turning little-endian words into big-endian ones. */
	private static byte[] swapWords(byte[] bytes, int wordSize) {
		byte[] swapped = new byte[bytes.length];
		for (int i = 0; i < bytes.length; i++) {
			int word = i - (i % wordSize);
			swapped[i] = bytes[word + wordSize - 1 - (i % wordSize)];
		}
		return swapped;
	}

	@Test
	void findsEveryShippedSignatureWhereItIsPlaced() throws Exception {
		Program program = programWithBlock(ProgramBuilder._X86);
		Set<String> expected = new LinkedHashSet<>();
		long offset = BASE + 0x10;
		for (CryptSignature signature : database.getSignatures()) {
			builder.setBytes(Long.toHexString(offset), signature.getBytes());
			expected.add(signature.getName() + "@" + builder.addr(offset));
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
		builder.setBytes("0x100400", signature("AES_Encryption_SBox").getBytes());

		assertEquals(Set.of("AES_Encryption_SBox@00100400"), search(program));
	}

	@Test
	void findsByteTableInBigEndianProgram() throws Exception {
		Program program = programWithBlock(ProgramBuilder._PPC_32);
		builder.setBytes("0x100400", signature("AES_Encryption_SBox").getBytes());

		assertEquals(Set.of("AES_Encryption_SBox@00100400"), search(program));
	}

	@Test
	void findsWordTableInLittleEndianProgram() throws Exception {
		Program program = programWithBlock(ProgramBuilder._X86);
		builder.setBytes("0x100400", signature("SHA256_K").getBytes());

		// SHACAL-2 uses the same round constants as SHA-256
		assertEquals(Set.of("SHA256_K@00100400", "SHACAL2_K@00100400"), search(program));
	}

	@Test
	void findsWordTableInBigEndianProgram() throws Exception {
		Program program = programWithBlock(ProgramBuilder._PPC_32);
		// The same 32-bit round constants, as a big-endian compiler lays them out
		builder.setBytes("0x100400", swapWords(signature("SHA256_K").getBytes(), 4));

		assertEquals(Set.of("SHA256_K@00100400", "SHACAL2_K@00100400"), search(program));
	}

	@Test
	void findsDoubleWordTableInBigEndianProgram() throws Exception {
		Program program = programWithBlock(ProgramBuilder._PPC_32);
		// 64-bit round constants are swapped eight bytes at a time
		builder.setBytes("0x100400", swapWords(signature("SHA512_K").getBytes(), 8));

		assertEquals(Set.of("SHA512_K@00100400"), search(program));
	}

	@Test
	void doesNotFindLittleEndianWordTableInBigEndianProgram() throws Exception {
		Program program = programWithBlock(ProgramBuilder._PPC_32);
		// A table in the other byte order is not what a big-endian program reads
		builder.setBytes("0x100400", signature("SHA256_K").getBytes());

		assertEquals(Set.of(), search(program));
	}
}
