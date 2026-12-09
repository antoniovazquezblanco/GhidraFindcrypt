package findcrypt;

import java.util.ArrayList;
import java.util.Collection;
import java.util.List;

import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressRange;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.Memory;
import ghidra.program.model.mem.MemoryAccessException;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

/**
 * Searches program memory for signatures. It only reports what it finds; it
 * changes nothing in the program.
 */
final class SignatureSearcher {

	/** Number of start positions examined per read. */
	static final int DEFAULT_CHUNK_SIZE = 1 << 20;

	private final SignatureMatcher matcher;
	private final int chunkSize;

	SignatureSearcher(Collection<CryptSignature> signatures) {
		this(signatures, DEFAULT_CHUNK_SIZE);
	}

	/**
	 * @param chunkSize number of start positions examined per read; tests use a
	 *                  small value to exercise the boundaries between reads
	 */
	SignatureSearcher(Collection<CryptSignature> signatures, int chunkSize) {
		if (chunkSize < 1) {
			throw new IllegalArgumentException("chunkSize must be positive");
		}
		this.matcher = new SignatureMatcher(signatures);
		this.chunkSize = chunkSize;
	}

	/**
	 * Finds every signature that starts inside {@code set}.
	 * <p>
	 * Only loaded, initialized memory is searched. A signature has to start inside
	 * {@code set}, but it may run past the end of it as long as the memory it runs
	 * into is contiguous and initialized.
	 *
	 * @return the findings, ordered by address
	 */
	List<Finding> search(Program program, AddressSetView set, TaskMonitor monitor)
			throws CancelledException {
		List<Finding> findings = new ArrayList<>();
		if (matcher.isEmpty()) {
			return findings;
		}

		Memory memory = program.getMemory();
		AddressSetView searchSet = set.intersect(memory.getLoadedAndInitializedAddressSet());

		// Each read fetches one chunk of start positions, plus enough bytes after
		// it to complete a signature that starts on the last of them.
		byte[] buffer = new byte[chunkSize + matcher.getMaxLength() - 1];

		monitor.initialize(searchSet.getNumAddresses());
		for (AddressRange range : searchSet) {
			long remaining = range.getLength();
			Address chunkStart = range.getMinAddress();
			while (remaining > 0) {
				monitor.checkCancelled();

				int starts = (int) Math.min(chunkSize, remaining);
				int read;
				try {
					read = memory.getBytes(chunkStart, buffer, 0,
						starts + matcher.getMaxLength() - 1);
				} catch (MemoryAccessException e) {
					// Memory changed under us; nothing more can be read from this range
					break;
				}

				Address base = chunkStart;
				matcher.match(buffer, read, starts,
					(signature, offset) -> findings.add(new Finding(base.add(offset), signature)));

				monitor.incrementProgress(starts);
				remaining -= starts;
				if (remaining > 0) {
					chunkStart = chunkStart.add(starts);
				}
			}
		}
		return findings;
	}
}
