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
import ghidra.program.model.lang.Endian;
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
	/** The TEA delta 0x9e3779b9 as stored by a little-endian machine. */
	private static final CryptSignature DELTA = new CryptSignature("DELTA", "B979379E");
	/** Two 32-bit words, which look different in each byte order. */
	private static final CryptConstant WORDS = new CryptConstant("WORDS", "0102030405060708", 4);

	private ProgramBuilder builder;
	private Program program;
	private MessageLog log;

	@BeforeAll
	static void initializeGhidra() throws Exception {
		GhidraTestSupport.initializeGhidra();
	}

	@BeforeEach
	void createLittleEndianProgram() throws Exception {
		createProgram(ProgramBuilder._X86);
	}

	private void createProgram(String language) throws Exception {
		if (builder != null) {
			builder.dispose();
		}
		builder = new ProgramBuilder("test", language);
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
		FindingMarkup markup = new FindingMarkup(program, log, true, true);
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
	void typesWordsStoredInTheByteOrderOfTheProgramAsWords() throws Exception {
		markUp(new Finding(builder.addr(0x1100), WORDS.getSignature(Endian.LITTLE)));

		assertEquals("dword[2]", dataTypeAt(0x1100));
	}

	@Test
	void typesWordsOfEverySizeAsWords() throws Exception {
		String hex = "0102030405060708";
		markUp(
			new Finding(builder.addr(0x1100), new CryptConstant("W16", hex, 2).getSignature(Endian.LITTLE)),
			new Finding(builder.addr(0x1200), new CryptConstant("W32", hex, 4).getSignature(Endian.LITTLE)),
			new Finding(builder.addr(0x1300), new CryptConstant("W64", hex, 8).getSignature(Endian.LITTLE)));

		assertEquals("word[4]", dataTypeAt(0x1100));
		assertEquals("dword[2]", dataTypeAt(0x1200));
		assertEquals("qword[1]", dataTypeAt(0x1300));
	}

	@Test
	void keepsWordsStoredInTheOtherByteOrderAsBytes() throws Exception {
		markUp(new Finding(builder.addr(0x1100), WORDS.getSignature(Endian.BIG)));

		assertEquals("byte[8]", dataTypeAt(0x1100));
	}

	@Test
	void typesBigEndianWordsAsWordsInABigEndianProgram() throws Exception {
		createProgram(ProgramBuilder._PPC_32);

		markUp(new Finding(builder.addr(0x1100), WORDS.getSignature(Endian.BIG)),
			new Finding(builder.addr(0x1200), WORDS.getSignature(Endian.LITTLE)));

		assertEquals("dword[2]", dataTypeAt(0x1100));
		assertEquals("byte[8]", dataTypeAt(0x1200));
	}

	@Test
	void typesWordsThatReadTheSameBothWaysAsWords() throws Exception {
		CryptConstant symmetric = new CryptConstant("SYMMETRIC", "636363637C7C7C7C", 4);

		markUp(new Finding(builder.addr(0x1100), symmetric.getSignatures().get(0)));

		assertEquals("dword[2]", dataTypeAt(0x1100));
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
	void pointsAtTheInstructionWhenTheConstantIsAnOperand() throws Exception {
		// 00001100  mov eax, 0x9e3779b9
		// 00001105  ret
		builder.setBytes("0x1100", "b8 b9 79 37 9e c3");
		builder.disassemble("0x1100", 6);
		assertNotNull(program.getListing().getInstructionAt(builder.addr(0x1100)));

		markUp(finding(0x1101, DELTA));

		assertEquals("DELTA (4 bytes, overlaps code)", bookmarkAt(0x1100));
		assertNull(bookmarkAt(0x1101));
		assertEquals(0, program.getSymbolTable().getSymbols(builder.addr(0x1101)).length);
		assertNotNull(program.getListing().getInstructionAt(builder.addr(0x1100)),
			"the instruction must survive");
	}

	@Test
	void doesNotLabelAConstantThatRunsIntoCode() throws Exception {
		// Data that happens to end where an instruction starts
		builder.setBytes("0x1200", "c3");
		builder.disassemble("0x1200", 1);

		markUp(finding(0x11f1, TABLE));

		assertEquals("TABLE (16 bytes, overlaps code)", bookmarkAt(0x11f1));
		assertNull(labelAt(0x11f1, "CRYPT_TABLE"));
		assertNull(dataTypeAt(0x11f1));
	}

	@Test
	void bookmarksAFindingWithItsNameAndSize() throws Exception {
		markUp(finding(0x1234, TABLE));

		assertEquals("TABLE (16 bytes)", bookmarkAt(0x1234));
	}

	@Test
	void bookmarkNamesTheByteOrderAWordConstantWasFoundIn() throws Exception {
		markUp(new Finding(builder.addr(0x1100), WORDS.getSignature(Endian.LITTLE)),
			new Finding(builder.addr(0x1200), WORDS.getSignature(Endian.BIG)));

		assertEquals("WORDS (8 bytes, little-endian)", bookmarkAt(0x1100));
		assertEquals("WORDS (8 bytes, big-endian)", bookmarkAt(0x1200));
	}

	@Test
	void bookmarkNamesTheByteOrderOfAWordConstantInsideAnInstruction() throws Exception {
		// 00001100  mov eax, 0x9e3779b9
		builder.setBytes("0x1100", "b8 b9 79 37 9e c3");
		builder.disassemble("0x1100", 6);
		CryptConstant delta = new CryptConstant("DELTA", "B979379E", 4);

		markUp(new Finding(builder.addr(0x1101), delta.getSignature(Endian.LITTLE)));

		assertEquals("DELTA (4 bytes, little-endian, overlaps code)", bookmarkAt(0x1100));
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
