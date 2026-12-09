package findcrypt;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collection;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/**
 * Finds every occurrence of a set of signatures in a byte buffer in one pass.
 * <p>
 * Signatures are indexed by their first {@value #PREFIX_LENGTH} bytes. The scan
 * looks every position up in that index and compares the remaining bytes only
 * for the few signatures that share the prefix, so its cost does not grow with
 * the number or the length of the signatures.
 * <p>
 * This class knows nothing about Ghidra; it only sees bytes.
 */
final class SignatureMatcher {

	/** Number of leading bytes a signature is indexed by. */
	static final int PREFIX_LENGTH = CryptSignature.MIN_LENGTH;

	/** Receives each match as it is found. */
	interface Listener {
		/**
		 * @param signature the signature that matched
		 * @param offset    where it starts in the searched buffer
		 */
		void matched(CryptSignature signature, int offset);
	}

	private final Map<Integer, List<CryptSignature>> byPrefix = new HashMap<>();

	/**
	 * Whether any signature starts with a given pair of bytes. Rules out nearly
	 * every position with one array read, before the map is consulted.
	 */
	private final boolean[] startsWith = new boolean[1 << 16];

	private int maxLength;

	SignatureMatcher(Collection<CryptSignature> signatures) {
		for (CryptSignature signature : signatures) {
			byte[] bytes = signature.getBytes();
			if (bytes.length < PREFIX_LENGTH) {
				throw new IllegalArgumentException("Signature " + signature.getName() +
					" is shorter than " + PREFIX_LENGTH + " bytes");
			}
			byPrefix.computeIfAbsent(prefixAt(bytes, 0), k -> new ArrayList<>()).add(signature);
			startsWith[firstTwoAt(bytes, 0)] = true;
			maxLength = Math.max(maxLength, bytes.length);
		}
	}

	/** @return the length of the longest signature, or 0 if there are none */
	int getMaxLength() {
		return maxLength;
	}

	/** @return true if there is nothing to search for */
	boolean isEmpty() {
		return byPrefix.isEmpty();
	}

	/**
	 * Reports every signature that starts at an offset below {@code startLimit} and
	 * lies completely within the first {@code length} bytes of {@code data}.
	 * <p>
	 * The two limits let a caller search a long stream in pieces: it reads each
	 * piece with some extra bytes at the end, and passes the size of the piece as
	 * {@code startLimit} so that a match is reported by exactly one piece.
	 * <p>
	 * Matches are reported in order of offset. Signatures matching at the same
	 * offset are reported in the order they were given to the constructor.
	 */
	void match(byte[] data, int length, int startLimit, Listener listener) {
		int end = Math.min(startLimit, length - PREFIX_LENGTH + 1);
		for (int start = 0; start < end; start++) {
			if (!startsWith[firstTwoAt(data, start)]) {
				continue;
			}
			List<CryptSignature> candidates = byPrefix.get(prefixAt(data, start));
			if (candidates == null) {
				continue;
			}
			for (CryptSignature candidate : candidates) {
				byte[] bytes = candidate.getBytes();
				if (bytes.length <= length - start &&
					Arrays.equals(data, start, start + bytes.length, bytes, 0, bytes.length)) {
					listener.matched(candidate, start);
				}
			}
		}
	}

	private static int firstTwoAt(byte[] data, int offset) {
		return ((data[offset] & 0xFF) << 8) | (data[offset + 1] & 0xFF);
	}

	private static int prefixAt(byte[] data, int offset) {
		return (firstTwoAt(data, offset) << 16) | firstTwoAt(data, offset + 2);
	}
}
