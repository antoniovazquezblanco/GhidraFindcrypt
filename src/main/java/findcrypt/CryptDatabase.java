package findcrypt;

import java.io.IOException;
import java.io.Reader;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

import com.google.gson.Gson;
import com.google.gson.JsonParseException;
import com.google.gson.reflect.TypeToken;

import ghidra.program.model.lang.Endian;
import ghidra.util.Msg;

/**
 * The constants we know of, read from a JSON file.
 *
 * @author torgo
 */
public class CryptDatabase {

	/** One entry of the JSON file, exactly as written there. */
	private static final class Entry {
		String name;
		String hexBytes;
		/** Absent from the file, and then 0, for constants made of single bytes. */
		int wordLength;
	}

	private final List<CryptConstant> constants;
	private final boolean bigEndian;

	public CryptDatabase() {
		this(false);
	}

	/**
	 * @param bigEndian true if the target program is big-endian; the signatures
	 *                  are then those of constants as a big-endian machine
	 *                  stores them
	 */
	public CryptDatabase(boolean bigEndian) {
		this.constants = new ArrayList<>();
		this.bigEndian = bigEndian;
	}

	/**
	 * Reads every constant from a JSON database.
	 *
	 * @throws IOException if the database is not valid JSON or an entry is
	 *                     malformed; the message names the offending entry
	 */
	public void parse(Reader reader) throws IOException {
		Gson gson = new Gson();
		final ArrayList<Entry> entries;
		try {
			entries = gson.fromJson(reader, new TypeToken<ArrayList<Entry>>() {
			}.getType());
		} catch (JsonParseException e) {
			throw new IOException("The signature database is not valid JSON: " + e.getMessage(), e);
		}
		if (entries == null) {
			throw new IOException("The signature database is empty");
		}

		int position = 0;
		for (Entry entry : entries) {
			position++;
			if (entry == null || entry.name == null || entry.name.isBlank()) {
				throw new IOException("Signature number " + position + " has no name");
			}
			if (entry.hexBytes == null) {
				throw new IOException("Signature '" + entry.name + "' has no hexBytes");
			}
			try {
				// A constant made of single bytes says nothing about its elements
				addConstant(entry.name, entry.hexBytes, entry.wordLength == 0 ? 1 : entry.wordLength);
			} catch (IllegalArgumentException e) {
				throw new IOException("Signature '" + entry.name + "': " + e.getMessage(), e);
			}
		}
	}
	
	public List<CryptConstant> getConstants() {
		return Collections.unmodifiableList(this.constants);
	}

	/** @return the byte sequences to search for, one for each constant */
	public List<CryptSignature> getSignatures() {
		Endian byteOrder = this.bigEndian ? Endian.BIG : Endian.LITTLE;
		List<CryptSignature> signatures = new ArrayList<>();
		for (CryptConstant constant : this.constants) {
			signatures.add(constant.getSignature(byteOrder));
		}
		return signatures;
	}

	/** Adds a constant made of single bytes. */
	public void addConstant(String name, String hexBytes) {
		addConstant(name, hexBytes, 1);
	}

	/**
	 * @param hexBytes    the constant as a little-endian machine stores it
	 * @param elementSize the size in bytes of each of its elements
	 * @throws IllegalArgumentException if the constant is malformed, see
	 *                                  {@link CryptConstant}
	 */
	public void addConstant(String name, String hexBytes, int elementSize) {
		this.constants.add(new CryptConstant(name, hexBytes, elementSize));
		Msg.debug(this, String.format("Added constant: %s", name));
	}
}
