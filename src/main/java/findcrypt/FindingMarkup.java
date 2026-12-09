package findcrypt;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import ghidra.app.util.importer.MessageLog;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.data.ArrayDataType;
import ghidra.program.model.data.ByteDataType;
import ghidra.program.model.data.DWordDataType;
import ghidra.program.model.data.DataType;
import ghidra.program.model.data.DataUtilities;
import ghidra.program.model.data.DataUtilities.ClearDataMode;
import ghidra.program.model.data.QWordDataType;
import ghidra.program.model.data.WordDataType;
import ghidra.program.model.lang.Endian;
import ghidra.program.model.listing.BookmarkType;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.InstructionIterator;
import ghidra.program.model.listing.Listing;
import ghidra.program.model.listing.Program;
import ghidra.program.model.symbol.SourceType;
import ghidra.program.model.util.CodeUnitInsertionException;
import ghidra.util.Msg;
import ghidra.util.exception.CancelledException;
import ghidra.util.exception.InvalidInputException;
import ghidra.util.task.TaskMonitor;

/**
 * Records findings in a program so that the user can see them.
 */
final class FindingMarkup {

	/** Prefix of every label created, so that they group together when sorted. */
	static final String LABEL_PREFIX = "CRYPT_";

	/** Category of the analysis bookmarks created, as shown in the Bookmarks window. */
	static final String BOOKMARK_CATEGORY = "Crypto Constant";

	private final Program program;
	private final MessageLog log;
	private final boolean createBookmarks;
	private final boolean applyDataTypes;

	/**
	 * @param program         the program to mark up; the caller must have a
	 *                        transaction open
	 * @param log             where problems are reported
	 * @param createBookmarks whether to bookmark each finding
	 * @param applyDataTypes  whether to define each finding as an array
	 */
	FindingMarkup(Program program, MessageLog log, boolean createBookmarks,
			boolean applyDataTypes) {
		this.program = program;
		this.log = log;
		this.createBookmarks = createBookmarks;
		this.applyDataTypes = applyDataTypes;
	}

	/**
	 * Marks up every finding. A problem with one finding is reported to the log and
	 * does not stop the others from being marked up.
	 */
	void apply(List<Finding> findings, TaskMonitor monitor) throws CancelledException {
		// Ghidra keeps one bookmark per address and category, so findings that end up
		// bookmarked at the same address have to be described together.
		Map<Address, List<String>> bookmarks = new LinkedHashMap<>();

		for (Finding finding : findings) {
			monitor.checkCancelled();

			CryptSignature signature = finding.signature();
			Address address = finding.address();
			Msg.info(this, String.format("Found %s @ %s - %d bytes", signature.getName(),
					address.toString(), finding.length()));

			Instruction instruction = instructionOverlapping(finding);
			if (instruction == null) {
				applyLabel(address, signature);
				if (applyDataTypes) {
					applyArray(finding);
				}
				bookmarks.computeIfAbsent(address, k -> new ArrayList<>())
						.add(describe(finding, false));
			} else {
				// The constant is part of an instruction, typically an immediate operand.
				// A label or data in the middle of an instruction would only damage the
				// listing, so point at the instruction instead.
				Address where = instruction.contains(address) ? instruction.getMinAddress() : address;
				bookmarks.computeIfAbsent(where, k -> new ArrayList<>())
						.add(describe(finding, true));
			}
		}

		if (!createBookmarks) {
			return;
		}

		// Add the bookmarks, so that every finding is listed in the Bookmarks window
		for (Map.Entry<Address, List<String>> bookmark : bookmarks.entrySet()) {
			program.getBookmarkManager().setBookmark(bookmark.getKey(), BookmarkType.ANALYSIS,
					BOOKMARK_CATEGORY, String.join(", ", bookmark.getValue()));
		}
	}

	/**
	 * @return the text of the bookmark for a finding, for example "SHA256_K (256
	 *         bytes, big-endian)"
	 */
	private static String describe(Finding finding, boolean overlapsCode) {
		List<String> details = new ArrayList<>();
		details.add(finding.length() + " bytes");
		// Worth saying because both byte orders are searched in every program
		Endian byteOrder = finding.signature().getByteOrder();
		if (byteOrder != null) {
			details.add(byteOrder + "-endian");
		}
		if (overlapsCode) {
			details.add("overlaps code");
		}
		return finding.signature().getName() + " (" + String.join(", ", details) + ")";
	}

	/** @return an instruction that shares bytes with the finding, or null if there is none */
	private Instruction instructionOverlapping(Finding finding) {
		Listing listing = program.getListing();
		Instruction containing = listing.getInstructionContaining(finding.address());
		if (containing != null) {
			return containing;
		}
		InstructionIterator later = listing.getInstructions(
				new AddressSet(finding.address(), finding.lastAddress()), true);
		return later.hasNext() ? later.next() : null;
	}

	private void applyLabel(Address address, CryptSignature signature) {
		try {
			program.getSymbolTable().createLabel(address, LABEL_PREFIX + signature.getName(), SourceType.ANALYSIS);
		} catch (InvalidInputException e) {
			log.appendMsg(String.format("Could not label %s at %s: %s", signature.getName(),
					address, e.getMessage()));
		}
	}

	/**
	 * Types the bytes of a finding as an array of its elements, unless something
	 * with a real type is already defined there.
	 */
	private void applyArray(Finding finding) {
		Address address = finding.address();
		DataType element = elementTypeOf(finding.signature());
		ArrayDataType dt = new ArrayDataType(element, finding.length() / element.getLength(),
				element.getLength());
		try {
			// Undefined data left behind by other analysis (undefined1, undefined4...)
			// carries no information and is replaced. Anything else is kept.
			DataUtilities.createData(program, address, dt, -1,
					ClearDataMode.CLEAR_ALL_UNDEFINED_CONFLICT_DATA);
		} catch (CodeUnitInsertionException e) {
			// An instruction or typed data is in the way. That is a normal outcome,
			// and the label and bookmark still mark the spot.
			Msg.debug(this, String.format("Left existing code or data at %s as it is", address));
		}
	}

	/**
	 * Picks the type to show the elements of a constant as.
	 * <p>
	 * Words are shown as words only when they are stored in the byte order the
	 * program reads data in. In the other order Ghidra would display every value
	 * byte-swapped, and plain bytes are the more honest view.
	 */
	private DataType elementTypeOf(CryptSignature signature) {
		Endian byteOrder = signature.getByteOrder();
		boolean readableAsWords = byteOrder == null ||
				byteOrder.isBigEndian() == program.getMemory().isBigEndian();
		if (!readableAsWords) {
			return ByteDataType.dataType;
		}
		return switch (signature.getConstant().getElementSize()) {
			case 2 -> WordDataType.dataType;
			case 4 -> DWordDataType.dataType;
			case 8 -> QWordDataType.dataType;
			default -> ByteDataType.dataType;
		};
	}

}
