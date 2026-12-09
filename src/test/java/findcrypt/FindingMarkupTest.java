package findcrypt;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;

import java.util.List;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import ghidra.app.util.importer.MessageLog;
import ghidra.program.database.ProgramBuilder;
import ghidra.program.model.address.Address;
import ghidra.program.model.data.DWordDataType;
import ghidra.program.model.data.Undefined4DataType;
import ghidra.program.model.listing.Bookmark;
import ghidra.program.model.listing.BookmarkType;
import ghidra.program.model.listing.Data;
import ghidra.program.model.listing.Program;
import ghidra.program.model.symbol.Symbol;
import ghidra.util.task.TaskMonitor;

/**
 * Checks what a finding turns into inside a program.
 */
class FindingMarkupTest {

	private static final String TABLE_HEX = "C0FFEE00112233445566778899AABBCC";
	private static final CryptSignature TABLE = new CryptSignature("TABLE", TABLE_HEX);
	/** Same bytes as TABLE under another name, as SHA256_K and SHACAL2_K are. */
	private static final CryptSignature TWIN = new CryptSignature("TWIN", TABLE_HEX);

	private ProgramBuilder builder;
	private Program program;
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
		log = new MessageLog();
	}

	@AfterEach
	void disposeProgram() {
		builder.dispose();
	}

	private Finding finding(long offset, CryptSignature signature) {
		return new Finding(builder.addr(offset), signature);
	}

	private void markUp(Finding... findings) throws Exception {
		FindingMarkup markup = new FindingMarkup(program, log);
		GhidraTestSupport.inTransaction(program,
			() -> markup.apply(List.of(findings), TaskMonitor.DUMMY));
	}

	private Symbol labelAt(long offset, String name) {
		return program.getSymbolTable().getGlobalSymbol(name, builder.addr(offset));
	}

	private String bookmarkAt(long offset) {
		Address address = builder.addr(offset);
		Bookmark bookmark = program.getBookmarkManager().getBookmark(address, BookmarkType.ANALYSIS,
			FindingMarkup.BOOKMARK_CATEGORY);
		return bookmark == null ? null : bookmark.getComment();
	}

	/** @return the name of the data type applied at the address, or null if there is none */
	private String dataTypeAt(long offset) {
		Data data = program.getListing().getDefinedDataAt(builder.addr(offset));
		return data == null ? null : data.getDataType().getName();
	}

	@Test
	void typesTheBytesAsAByteArray() throws Exception {
		markUp(finding(0x1234, TABLE));

		assertEquals("byte[16]", dataTypeAt(0x1234));
	}

	@Test
	void replacesUndefinedDataLeftByOtherAnalysis() throws Exception {
		builder.applyDataType("0x1238", Undefined4DataType.dataType);

		markUp(finding(0x1234, TABLE));

		assertEquals("byte[16]", dataTypeAt(0x1234));
	}

	@Test
	void keepsDataThatAlreadyHasARealType() throws Exception {
		builder.applyDataType("0x1238", DWordDataType.dataType);

		markUp(finding(0x1234, TABLE));

		assertNull(dataTypeAt(0x1234));
		assertEquals("dword", dataTypeAt(0x1238));
		// The finding is still recorded
		assertNotNull(labelAt(0x1234, "CRYPT_TABLE"));
		assertEquals("TABLE (16 bytes)", bookmarkAt(0x1234));
		assertEquals("", log.toString());
	}

	@Test
	void bookmarksAFindingWithItsNameAndSize() throws Exception {
		markUp(finding(0x1234, TABLE));

		assertEquals("TABLE (16 bytes)", bookmarkAt(0x1234));
	}

	@Test
	void describesEveryFindingAtAnAddressInOneBookmark() throws Exception {
		markUp(finding(0x1234, TABLE), finding(0x1234, TWIN));

		assertEquals("TABLE (16 bytes), TWIN (16 bytes)", bookmarkAt(0x1234));
		assertNotNull(labelAt(0x1234, "CRYPT_TABLE"));
		assertNotNull(labelAt(0x1234, "CRYPT_TWIN"));
	}

	@Test
	void markingUpAgainKeepsASingleBookmark() throws Exception {
		markUp(finding(0x1234, TABLE));
		markUp(finding(0x1234, TABLE));

		assertEquals(1, program.getBookmarkManager().getBookmarkCount(BookmarkType.ANALYSIS));
	}
}
