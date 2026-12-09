package findcrypt;

import ghidra.app.util.importer.MessageLog;
import ghidra.program.model.address.Address;
import ghidra.program.model.data.ArrayDataType;
import ghidra.program.model.data.ByteDataType;
import ghidra.program.model.listing.Program;
import ghidra.program.model.symbol.SourceType;
import ghidra.program.model.util.CodeUnitInsertionException;
import ghidra.util.Msg;
import ghidra.util.exception.InvalidInputException;

/**
 * Records findings in a program so that the user can see them.
 */
final class FindingMarkup {

	/** Prefix of every label created, so that they group together when sorted. */
	static final String LABEL_PREFIX = "CRYPT_";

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
	 * Marks up one finding. A problem with one finding is reported to the log and
	 * does not stop the others from being marked up.
	 */
	void apply(Finding finding) {
		CryptSignature signature = finding.signature();
		Address found_addr = finding.address();

		Msg.info(this, String.format("Labelled %s @ %s - %d bytes", signature.getName(),
				found_addr.toString(), signature.getBytes().length));

		// Add a symbol
		try {
			program.getSymbolTable().createLabel(found_addr, LABEL_PREFIX + signature.getName(), SourceType.ANALYSIS);
		} catch (InvalidInputException e) {
			log.appendMsg(String.format("Could not label %s at %s: %s", signature.getName(),
					found_addr, e.getMessage()));
		}

		// Add a comment
		program.getListing().setComment(found_addr, 0, String.format("Crypt constant %s - %d bytes",
				signature.getName(), signature.getBytes().length));

		// Try to create an array
		ArrayDataType dt = new ArrayDataType(new ByteDataType(), signature.getBytes().length, 1);
		try {
			program.getListing().createData(found_addr, dt);
		} catch (CodeUnitInsertionException e) {
			// We failed to attach the datatype, this is probably due to existing data
			// If that's the case, we probably don't want to overwrite it...
			Msg.warn(this, "Could not apply datatype for crypt constant", e);
		}
	}
}
