package findcrypt;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.ArrayList;
import java.util.HexFormat;
import java.util.List;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import ghidra.program.database.ProgramBuilder;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.listing.Program;
import ghidra.util.task.TaskMonitor;

class SignatureSearcherTest {

	private static final String TABLE_HEX = "C0FFEE00112233445566778899AABBCC";
	private static final CryptSignature TABLE = new CryptSignature("TABLE", TABLE_HEX);
	private static final CryptSignature SHORT = new CryptSignature("SHORT", "0BADF00D");

	/** Small enough that a 16-byte signature always crosses a read boundary. */
	private static final int TINY_CHUNK = 8;

	private ProgramBuilder builder;

	@BeforeAll
	static void initializeGhidra() throws Exception {
		GhidraTestSupport.initializeGhidra();
	}

	@AfterEach
	void disposeProgram() {
		if (builder != null) {
			builder.dispose();
		}
	}

	/** Creates a program with one zero-filled block of 0x1000 bytes at 0x1000. */
	private Program programWithBlock(String language) throws Exception {
		builder = new ProgramBuilder("test", language);
		builder.createMemory("ram", "0x1000", 0x1000);
		return builder.getProgram();
	}

	private static List<String> search(Program program, AddressSetView set, int chunkSize,
			CryptSignature... signatures) throws Exception {
		SignatureSearcher searcher = new SignatureSearcher(List.of(signatures), chunkSize);
		List<String> found = new ArrayList<>();
		for (Finding finding : searcher.search(program, set, TaskMonitor.DUMMY)) {
			found.add(finding.signature().getName() + "@" + finding.address());
		}
		return found;
	}

	private static List<String> searchAll(Program program, int chunkSize,
			CryptSignature... signatures) throws Exception {
		return search(program, program.getMemory(), chunkSize, signatures);
	}

	@Test
	void findsSignatureInLittleEndianProgram() throws Exception {
		Program program = programWithBlock(ProgramBuilder._X86);
		builder.setBytes("0x1234", TABLE_HEX);

		assertEquals(List.of("TABLE@00001234"),
			searchAll(program, SignatureSearcher.DEFAULT_CHUNK_SIZE, TABLE));
	}

	@Test
	void findsSameBytesInBigEndianProgram() throws Exception {
		Program program = programWithBlock(ProgramBuilder._PPC_32);
		builder.setBytes("0x1234", TABLE_HEX);

		assertEquals(List.of("TABLE@00001234"),
			searchAll(program, SignatureSearcher.DEFAULT_CHUNK_SIZE, TABLE));
	}

	@Test
	void findsEveryOccurrenceOfEverySignatureInAddressOrder() throws Exception {
		Program program = programWithBlock(ProgramBuilder._X86);
		builder.setBytes("0x1800", TABLE_HEX);
		builder.setBytes("0x1100", "0BADF00D");
		builder.setBytes("0x1040", TABLE_HEX);

		assertEquals(List.of("TABLE@00001040", "SHORT@00001100", "TABLE@00001800"),
			searchAll(program, SignatureSearcher.DEFAULT_CHUNK_SIZE, TABLE, SHORT));
	}

	@Test
	void findsSignaturesWhereverTheyFallRelativeToAReadBoundary() throws Exception {
		Program program = programWithBlock(ProgramBuilder._X86);
		// With 8-byte chunks, reads start at 0x1000, 0x1008, 0x1010...
		builder.setBytes("0x1007", TABLE_HEX); // starts on the last byte of a chunk
		builder.setBytes("0x1040", TABLE_HEX); // starts on the first byte of a chunk
		builder.setBytes("0x1083", TABLE_HEX); // starts in the middle of a chunk

		assertEquals(List.of("TABLE@00001007", "TABLE@00001040", "TABLE@00001083"),
			searchAll(program, TINY_CHUNK, TABLE));
	}

	@Test
	void reportsEachOccurrenceOnceAcrossReads() throws Exception {
		Program program = programWithBlock(ProgramBuilder._X86);
		builder.setBytes("0x1006", "0BADF00D"); // straddles the boundary at 0x1008

		assertEquals(List.of("SHORT@00001006"), searchAll(program, TINY_CHUNK, SHORT, TABLE));
	}

	@Test
	void findsSignatureEndingOnTheLastByteOfABlock() throws Exception {
		Program program = programWithBlock(ProgramBuilder._X86);
		builder.setBytes("0x1ff0", TABLE_HEX);

		assertEquals(List.of("TABLE@00001ff0"), searchAll(program, TINY_CHUNK, TABLE));
	}

	@Test
	void ignoresSignatureCutOffByTheEndOfABlock() throws Exception {
		Program program = programWithBlock(ProgramBuilder._X86);
		builder.setBytes("0x1ff8", TABLE_HEX.substring(0, 16));

		assertTrue(searchAll(program, TINY_CHUNK, TABLE).isEmpty());
	}

	@Test
	void findsSignatureSpanningTwoAdjacentBlocks() throws Exception {
		Program program = programWithBlock(ProgramBuilder._X86);
		builder.createMemory("more", "0x2000", 0x100);
		builder.setBytes("0x1ff8", TABLE_HEX);

		assertEquals(List.of("TABLE@00001ff8"),
			searchAll(program, SignatureSearcher.DEFAULT_CHUNK_SIZE, TABLE));
	}

	@Test
	void onlyReportsSignaturesThatStartInsideTheSet() throws Exception {
		Program program = programWithBlock(ProgramBuilder._X86);
		builder.setBytes("0x1100", TABLE_HEX);
		builder.setBytes("0x1200", TABLE_HEX);
		builder.setBytes("0x1300", TABLE_HEX);
		AddressSet set = new AddressSet(builder.addr(0x1180), builder.addr(0x127f));

		assertEquals(List.of("TABLE@00001200"), search(program, set, TINY_CHUNK, TABLE));
	}

	@Test
	void reportsSignatureThatStartsInsideTheSetAndRunsPastIt() throws Exception {
		Program program = programWithBlock(ProgramBuilder._X86);
		builder.setBytes("0x1200", TABLE_HEX);
		AddressSet set = new AddressSet(builder.addr(0x1200), builder.addr(0x1200));

		assertEquals(List.of("TABLE@00001200"), search(program, set, TINY_CHUNK, TABLE));
	}

	@Test
	void skipsUninitializedMemory() throws Exception {
		Program program = programWithBlock(ProgramBuilder._X86);
		builder.createUninitializedMemory("bss", "0x8000", 0x100);
		builder.setBytes("0x1100", TABLE_HEX);

		assertEquals(List.of("TABLE@00001100"), searchAll(program, TINY_CHUNK, TABLE));
	}

	@Test
	void findsSignatureLongerThanAChunk() throws Exception {
		Program program = programWithBlock(ProgramBuilder._X86);
		byte[] big = new byte[300];
		for (int i = 0; i < big.length; i++) {
			big[i] = (byte) (i * 7 + 1);
		}
		CryptSignature longSignature = new CryptSignature("LONG", HexFormat.of().formatHex(big));
		builder.setBytes("0x1403", big);

		assertEquals(List.of("LONG@00001403"), searchAll(program, TINY_CHUNK, longSignature));
	}

	@Test
	void findsNothingWithoutSignatures() throws Exception {
		Program program = programWithBlock(ProgramBuilder._X86);

		assertTrue(searchAll(program, TINY_CHUNK).isEmpty());
	}
}
