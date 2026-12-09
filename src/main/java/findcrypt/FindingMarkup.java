package findcrypt;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.stream.Collectors;

import ghidra.app.util.importer.MessageLog;
import ghidra.program.model.address.Address;
import ghidra.program.model.data.ArrayDataType;
import ghidra.program.model.data.ByteDataType;
import ghidra.program.model.data.DataUtilities;
import ghidra.program.model.data.DataUtilities.ClearDataMode;
import ghidra.program.model.listing.BookmarkType;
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

	/**
	 * @param program the program to mark up; the caller must have a transaction open
	 * @param log     where problems are reported
	 */
	FindingMarkup(Program program, MessageLog log) {
		this.program = program;
		this.log = log;
	}

	/**
	 * Marks up every finding. A problem with one finding is reported to the log and
	 * does not stop the others from being marked up.
	 */
	void apply(List<Finding> findings, TaskMonitor monitor) throws CancelledException {
		// Ghidra keeps one bookmark per address and category, so findings that share
		// an address have to be described together.
		Map<Address, List<Finding>> byAddress = new LinkedHashMap<>();
		for (Finding finding : findings) {
			byAddress.computeIfAbsent(finding.address(), k -> new ArrayList<>()).add(finding);
		}

		for (Map.Entry<Address, List<Finding>> entry : byAddress.entrySet()) {
			monitor.checkCancelled();
			applyAt(entry.getKey(), entry.getValue());
		}
	}

	private void applyAt(Address address, List<Finding> findings) {
		for (Finding finding : findings) {
			CryptSignature signature = finding.signature();

			Msg.info(this, String.format("Found %s @ %s - %d bytes", signature.getName(),
					address.toString(), finding.length()));

			// Add a symbol
			try {
				program.getSymbolTable().createLabel(address, LABEL_PREFIX + signature.getName(), SourceType.ANALYSIS);
			} catch (InvalidInputException e) {
				log.appendMsg(String.format("Could not label %s at %s: %s", signature.getName(),
						address, e.getMessage()));
			}

			applyByteArray(address, finding.length());
		}

		// Add a bookmark, so that every finding is listed in the Bookmarks window
		program.getBookmarkManager().setBookmark(address, BookmarkType.ANALYSIS, BOOKMARK_CATEGORY,
				describe(findings));
	}

	/**
	 * Types the bytes of a finding as a byte array, unless something with a real
	 * type is already defined there.
	 */
	private void applyByteArray(Address address, int length) {
		ArrayDataType dt = new ArrayDataType(ByteDataType.dataType, length, 1);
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

	/** @return for example "SHA256_K (256 bytes), SHACAL2_K (256 bytes)" */
	private static String describe(List<Finding> findings) {
		return findings.stream()
				.map(f -> String.format("%s (%d bytes)", f.signature().getName(), f.length()))
				.collect(Collectors.joining(", "));
	}
}
