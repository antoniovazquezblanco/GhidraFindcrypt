package findcrypt;

import ghidra.program.model.lang.Endian;

/**
 * A sequence of bytes we can search for: a {@link CryptConstant} laid out in
 * one byte order.
 *
 * @author torgo
 */
public final class CryptSignature {
	/** The shortest constant that can be searched for, in bytes. */
	public static final int MIN_LENGTH = 4;

	private final CryptConstant constant;
	private final Endian byteOrder;
	private final byte[] data;

	/**
	 * Creates the signature of a constant made of single bytes.
	 *
	 * @throws IllegalArgumentException if hexBytes is not a hex string, or is
	 *                                  shorter than {@link #MIN_LENGTH} bytes
	 */
	public CryptSignature(String name, String hexBytes) {
		this(new CryptConstant(name, hexBytes).getSignature(Endian.LITTLE));
	}

	private CryptSignature(CryptSignature other) {
		this(other.constant, other.byteOrder, other.data);
	}

	/**
	 * @param constant  the constant this is a layout of
	 * @param byteOrder the byte order of the layout, or null if the constant has
	 *                  only one layout
	 * @param data      the bytes of the layout; kept as they are, not copied
	 */
	CryptSignature(CryptConstant constant, Endian byteOrder, byte[] data) {
		this.constant = constant;
		this.byteOrder = byteOrder;
		this.data = data;
	}

	/** @return the bytes to search for; callers must not modify them */
	public byte[] getBytes() {
		return this.data;
	}

	/** @return the name of the constant */
	public String getName() {
		return this.constant.getName();
	}

	public CryptConstant getConstant() {
		return this.constant;
	}

	/**
	 * @return the byte order of this layout, or null if the constant is the same
	 *         bytes in either order
	 */
	public Endian getByteOrder() {
		return this.byteOrder;
	}
}
