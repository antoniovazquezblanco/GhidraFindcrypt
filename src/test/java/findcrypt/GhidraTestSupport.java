package findcrypt;

import java.io.IOException;

import ghidra.GhidraApplicationLayout;
import ghidra.framework.Application;
import ghidra.framework.ApplicationConfiguration;
import ghidra.program.model.listing.Program;

/**
 * Shared plumbing for tests that need a Ghidra program.
 */
final class GhidraTestSupport {

	private GhidraTestSupport() {
	}

	/**
	 * Programs cannot be created until the Ghidra application is initialized, and
	 * that may happen only once per JVM.
	 */
	static synchronized void initializeGhidra() throws IOException {
		if (!Application.isInitialized()) {
			Application.initializeApplication(new GhidraApplicationLayout(),
				new ApplicationConfiguration());
		}
	}

	/** An action that changes a program and may fail. */
	interface ProgramChange {
		void run() throws Exception;
	}

	/** Runs a change inside a transaction, as Ghidra requires for any program edit. */
	static void inTransaction(Program program, ProgramChange change) throws Exception {
		int transaction = program.startTransaction("test");
		try {
			change.run();
		} finally {
			program.endTransaction(transaction, true);
		}
	}
}
