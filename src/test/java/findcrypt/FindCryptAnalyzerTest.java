package findcrypt;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import ghidra.app.util.importer.MessageLog;
import ghidra.program.database.ProgramBuilder;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.data.Array;
import ghidra.program.model.data.ByteDataType;
import ghidra.program.model.listing.Data;
import ghidra.program.model.listing.Program;
import ghidra.program.model.symbol.Symbol;
import ghidra.util.task.TaskMonitor;

/**
 * Runs the analyzer the way Ghidra does, against small synthetic programs.
 */
class FindCryptAnalyzerTest {

	private static final String TABLE_HEX = "C0FFEE00112233445566778899AABBCC";

	private ProgramBuilder builder;
	private Program program;
	private CryptDatabase database;
	private MessageLog log;

	@BeforeAll
	static void initializeGhidra() throws Exception {
		GhidraTestSupport.initializeGhidra();
	}

	@BeforeEach
	void createProgram() throws Exception {
		builder = new ProgramBuilder("test", ProgramBuilder._X86);
		builder.createMemory("ram", "0x1000", 0x1000);
		program = builder.getProgram();
		database = new CryptDatabase();
		database.addSignature("TABLE", TABLE_HEX);
		log = new MessageLog();
	}

	@AfterEach
	void disposeProgram() {
		builder.dispose();
	}

	private boolean analyze(AddressSetView set) throws Exception {
		FindCryptAnalyzer analyzer = new FindCryptAnalyzer(database);
		boolean[] result = new boolean[1];
		GhidraTestSupport.inTransaction(program,
			() -> result[0] = analyzer.added(program, set, TaskMonitor.DUMMY, log));
		return result[0];
	}

	private Symbol labelAt(long offset, String name) {
		return program.getSymbolTable().getGlobalSymbol(name, builder.addr(offset));
	}

	@Test
	void labelsAndTypesAFinding() throws Exception {
		builder.setBytes("0x1234", TABLE_HEX);

		assertTrue(analyze(program.getMemory()));

		Address address = builder.addr(0x1234);
		assertNotNull(labelAt(0x1234, "CRYPT_TABLE"));
		Data data = program.getListing().getDataAt(address);
		Array array = assertInstanceOf(Array.class, data.getDataType());
		assertInstanceOf(ByteDataType.class, array.getDataType());
		assertEquals(16, array.getNumElements());
	}

	@Test
	void onlyMarksUpFindingsInsideTheAnalyzedAddresses() throws Exception {
		builder.setBytes("0x1100", TABLE_HEX);
		builder.setBytes("0x1200", TABLE_HEX);
		builder.setBytes("0x1300", TABLE_HEX);

		assertTrue(analyze(new AddressSet(builder.addr(0x1180), builder.addr(0x127f))));

		assertNull(labelAt(0x1100, "CRYPT_TABLE"));
		assertNotNull(labelAt(0x1200, "CRYPT_TABLE"));
		assertNull(labelAt(0x1300, "CRYPT_TABLE"));
	}

	@Test
	void reportsOnlyTheLongerOfTwoNestedSignatures() throws Exception {
		// PREFIX is the first half of TABLE, as the MD4 state is the start of SHA-1's
		database.addSignature("PREFIX", TABLE_HEX.substring(0, 16));
		builder.setBytes("0x1234", TABLE_HEX);
		builder.setBytes("0x1400", TABLE_HEX.substring(0, 16));

		assertTrue(analyze(program.getMemory()));

		assertNotNull(labelAt(0x1234, "CRYPT_TABLE"));
		assertNull(labelAt(0x1234, "CRYPT_PREFIX"));
		// On its own, the shorter signature is still reported
		assertNotNull(labelAt(0x1400, "CRYPT_PREFIX"));
	}

	@Test
	void keepsGoingWhenOneFindingCannotBeLabelled() throws Exception {
		database.addSignature("NOT A VALID NAME", "0BADF00D");
		builder.setBytes("0x1100", "0BADF00D");
		builder.setBytes("0x1234", TABLE_HEX);

		assertTrue(analyze(program.getMemory()));

		assertNotNull(labelAt(0x1234, "CRYPT_TABLE"));
		assertTrue(log.toString().contains("NOT A VALID NAME"), log.toString());
	}

	@Test
	void analyzingTwiceChangesNothing() throws Exception {
		builder.setBytes("0x1234", TABLE_HEX);

		assertTrue(analyze(program.getMemory()));
		assertTrue(analyze(program.getMemory()));

		assertEquals(1, program.getSymbolTable().getSymbols(builder.addr(0x1234)).length);
		assertEquals("", log.toString());
	}
}
