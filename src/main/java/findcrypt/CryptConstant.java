package findcrypt;

import java.util.Arrays;
import java.util.HexFormat;
import java.util.List;
import java.util.Set;

import ghidra.program.model.lang.Endian;

/**
 * A known constant, as the signature database lists it.
 * <p>
 * A constant is a sequence of elements of one size: single bytes for an S-box,
 * 32-bit words for the SHA-256 round constants. What it looks like in memory
 * depends on the byte order of whatever stored it, so a constant is not
 * searched for directly. {@link #getSignatures()} gives the byte sequences to
 * look for.
 */
public final class CryptConstant {

	/** The sizes, in bytes, of the elements a constant can be made of. */
	public static final Set<Integer> ELEMENT_SIZES = Set.of(1, 2, 4, 8);

	private final String name;
	private final int elementSize;
	/** The elements one after another, each in little-endian byte order. */
	private final byte[] littleEndian;

	/**
	 * Creates a constant made of single bytes.
	 *
	 * @throws IllegalArgumentException as for
	 *                                  {@link #CryptConstant(String, String, int)}
	 */
	public CryptConstant(String name, String hexBytes) {
		this(name, hexBytes, 1);
	}

	/**
	 * @param name        the name of the constant
	 * @param hexBytes    the constant as a little-endian machine stores it
	 * @param elementSize the size in bytes of each element
	 * @throws IllegalArgumentException if hexBytes is not a hex string, if the
	 *                                  element size is not one of
	 *                                  {@link #ELEMENT_SIZES}, or if the constant
	 *                                  is too short or not a whole number of
	 *                                  elements
	 */
	public CryptConstant(String name, String hexBytes, int elementSize) {
		if (!ELEMENT_SIZES.contains(elementSize)) {
			throw new IllegalArgumentException(
				"an element size of " + elementSize + " bytes is not supported");
		}
		byte[] bytes = HexFormat.of().parseHex(hexBytes);
		if (bytes.length < CryptSignature.MIN_LENGTH) {
			throw new IllegalArgumentException(bytes.length +
				" bytes is too short, the minimum is " + CryptSignature.MIN_LENGTH);
		}
		if (bytes.length % elementSize != 0) {
			throw new IllegalArgumentException(bytes.length +
				" bytes is not a whole number of " + elementSize + "-byte elements");
		}
		this.name = name;
		this.elementSize = elementSize;
		this.littleEndian = bytes;
	}

	public String getName() {
		return this.name;
	}

	/** @return the size in bytes of each element; 1 for a constant made of bytes */
	public int getElementSize() {
		return this.elementSize;
	}

	/** @return the size of the whole constant in bytes */
	public int getLength() {
		return this.littleEndian.length;
	}

	/**
	 * @return the byte sequence a machine of the given byte order stores this
	 *         constant as
	 */
	public CryptSignature getSignature(Endian byteOrder) {
		byte[] bigEndian = swapElements(this.littleEndian, this.elementSize);
		if (Arrays.equals(this.littleEndian, bigEndian)) {
			// Bytes, or elements that read the same both ways: there is only one layout
			return new CryptSignature(this, null, this.littleEndian);
		}
		return new CryptSignature(this, byteOrder,
			byteOrder == Endian.BIG ? bigEndian : this.littleEndian);
	}

	/**
	 * @return every distinct byte sequence this constant can be stored as: one if
	 *         its bytes are the same in either byte order, otherwise two
	 */
	public List<CryptSignature> getSignatures() {
		CryptSignature little = getSignature(Endian.LITTLE);
		if (little.getByteOrder() == null) {
			return List.of(little);
		}
		return List.of(little, getSignature(Endian.BIG));
	}

	/** @return a copy of the bytes with the byte order of every element reversed */
	private static byte[] swapElements(byte[] bytes, int elementSize) {
		byte[] swapped = new byte[bytes.length];
		for (int element = 0; element < bytes.length; element += elementSize) {
			for (int i = 0; i < elementSize; i++) {
				swapped[element + i] = bytes[element + elementSize - 1 - i];
			}
		}
		return swapped;
	}
}
