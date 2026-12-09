package findcrypt;

import java.util.HexFormat;

/**
 * A cryptographic constant we can search for
 *
 * @author torgo
 */
public class CryptSignature {
	/** The shortest constant that can be searched for, in bytes. */
	public static final int MIN_LENGTH = 4;

	private final String name;
	private transient final byte[] data;
	private final String hexBytes;
	// Size in bytes of the words the constant is made of (1 = plain bytes / unknown)
	private final int wordLength;

	/**
	 * @throws IllegalArgumentException if hexBytes is not a hex string, or is
	 *                                  shorter than {@link #MIN_LENGTH} bytes
	 */
	public CryptSignature(String name, String hexBytes) {
		this(name, hexBytes, 1, false);
	}

	/**
	 * @param name       signature name
	 * @param hexBytes   the constant as stored by a little-endian target
	 * @param wordLength size in bytes of each word in the constant (values below 2 mean byte data)
	 * @param bigEndian  true if the target is big-endian, in which case each word is byte-swapped
	 */
	public CryptSignature(String name, String hexBytes, int wordLength, boolean bigEndian) {
		this.name = name;
		this.hexBytes = hexBytes;
		this.wordLength = wordLength > 1 ? wordLength : 1;
		byte[] bytes = hexStringToByteArray(this.hexBytes);
		if (bytes.length < MIN_LENGTH) {
			throw new IllegalArgumentException(bytes.length +
				" bytes is too short, the minimum is " + MIN_LENGTH);
		}
		if (bigEndian && this.wordLength > 1) {
			swapWords(bytes, this.wordLength);
		}
		this.data = bytes;
	}
	
	public byte[] getBytes() {
		return this.data;
	}
	
	public String getName() {
		return this.name;
	}

	public String getHexBytes() {
		return this.hexBytes;
	}

	public int getWordLength() {
		// Signatures loaded from JSON without a wordLength key have 0 here
		return this.wordLength > 1 ? this.wordLength : 1;
	}

	/**
	 * Reverses the byte order of every complete word in the array, in place.
	 * Trailing bytes that don't fill a whole word are left untouched.
	 */
	public static void swapWords(byte[] data, int wordLength) {
		for (int w = 0; w + wordLength <= data.length; w += wordLength) {
			for (int i = w, j = w + wordLength - 1; i < j; i++, j--) {
				byte tmp = data[i];
				data[i] = data[j];
				data[j] = tmp;
			}
		}
	}

	/**
	 * @throws IllegalArgumentException if the string has an odd length or contains
	 *                                  anything other than hex digits
	 */
	public static byte[] hexStringToByteArray(String s) {
		return HexFormat.of().parseHex(s);
	}

}
