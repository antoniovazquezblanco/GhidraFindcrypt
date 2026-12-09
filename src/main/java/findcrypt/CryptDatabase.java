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
		final ArrayList<CryptSignature> loadedSignatures;
		try {
			loadedSignatures = gson.fromJson(reader, new TypeToken<ArrayList<CryptSignature>>() {
			}.getType());
		} catch (JsonParseException e) {
			throw new IOException("The signature database is not valid JSON: " + e.getMessage(), e);
		}
		if (loadedSignatures == null) {
			throw new IOException("The signature database is empty");
		}

		int position = 0;
		for (CryptSignature signature : loadedSignatures) {
			position++;
			if (signature == null || signature.getName() == null || signature.getName().isBlank()) {
				throw new IOException("Signature number " + position + " has no name");
			}
			String name = signature.getName();
			if (signature.getHexBytes() == null) {
				throw new IOException("Signature '" + name + "' has no hexBytes");
			}
			try {
				addSignature(name, signature.getHexBytes(), signature.getWordLength());
			} catch (IllegalArgumentException e) {
				throw new IOException("Signature '" + name + "': " + e.getMessage(), e);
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
