package findcrypt;

import java.io.IOException;
import java.io.Reader;
import java.util.ArrayList;

import com.google.gson.Gson;
import com.google.gson.JsonParseException;
import com.google.gson.reflect.TypeToken;

import ghidra.util.Msg;

/**
 * A simple data structure that deserializes {@link CryptSignature}
 * objects from a file.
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

	private final ArrayList<CryptSignature> signatures;
	private final boolean bigEndian;

	public CryptDatabase() {
		this(false);
	}

	/**
	 * @param bigEndian true if the target program is big-endian; multi-byte
	 *                  signatures (wordLength > 1) are then byte-swapped on load
	 */
	public CryptDatabase(boolean bigEndian) {
		this.signatures = new ArrayList<>();
		this.bigEndian = bigEndian;
	}

	/**
	 * Reads every signature from a JSON database.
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
				addSignature(entry.name, entry.hexBytes, entry.wordLength);
			} catch (IllegalArgumentException e) {
				throw new IOException("Signature '" + entry.name + "': " + e.getMessage(), e);
			}
		}
	}
	
	public ArrayList<CryptSignature> getSignatures() {
		return this.signatures;
	}
	
	public void addSignature(String name, String hexString) {
		addSignature(name, hexString, 1);
	}

	public void addSignature(String name, String hexString, int wordLength) {
		CryptSignature sig = new CryptSignature(name, hexString, wordLength, this.bigEndian);
		this.signatures.add(sig);
		Msg.debug(this, String.format("Added signature: %s", sig.getName()));
	}
}
