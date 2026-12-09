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

	/**
	 * @throws IllegalArgumentException if hexBytes is not a hex string, or is
	 *                                  shorter than {@link #MIN_LENGTH} bytes
	 */
	public CryptSignature(String name, String hexBytes) {
		this.name = name;
		this.hexBytes = hexBytes;
		this.data = hexStringToByteArray(this.hexBytes);
		if (this.data.length < MIN_LENGTH) {
			throw new IllegalArgumentException(this.data.length +
				" bytes is too short, the minimum is " + MIN_LENGTH);
		}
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

	/**
	 * @throws IllegalArgumentException if the string has an odd length or contains
	 *                                  anything other than hex digits
	 */
	public static byte[] hexStringToByteArray(String s) {
		return HexFormat.of().parseHex(s);
	}

}
