/* ###
 * IP: GHIDRA
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 * 
 *      http://www.apache.org/licenses/LICENSE-2.0
 * 
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package findcrypt;

import java.io.IOException;
import java.io.Reader;
import java.nio.file.Files;
import java.util.List;

import generic.jar.ResourceFile;
import ghidra.app.services.AbstractAnalyzer;
import ghidra.app.services.AnalyzerType;
import ghidra.app.util.importer.MessageLog;
import ghidra.framework.Application;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.listing.Program;
import ghidra.util.Msg;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

/**
 * This analyzer searches through program bytes to locate cryptographic constants and labels them.
 */
public class FindCryptAnalyzer extends AbstractAnalyzer {
	
	private CryptDatabase database;

	public FindCryptAnalyzer() {
		super("Find Crypt", "Find common cryptographic constants", AnalyzerType.BYTE_ANALYZER);
		this.database = null;
	}

	/**
	 * Creates an analyzer that searches for the given signatures instead of loading
	 * the shipped database. This exists for tests.
	 */
	FindCryptAnalyzer(CryptDatabase database) {
		this();
		this.database = database;
	}

	@Override
	public boolean getDefaultEnablement(Program program) {
		// We're on by default
		return true;
	}

	@Override
	public boolean canAnalyze(Program program) {
		// We can analyze anything with bytes!
		return true;
	}

	@Override
	public boolean added(Program program, AddressSetView set, TaskMonitor monitor, MessageLog log)
			throws CancelledException {
		
		// If the database hasn't yet been opened, we'll open it
		if (this.database == null) {
			try {
				this.database = new CryptDatabase();
				ResourceFile resourceFile = Application.getModuleDataFile("database.json");
				Msg.info(this, "Loading FindCrypt signature database from file");

				try (Reader reader = Files.newBufferedReader(resourceFile.getFile(true).toPath())) {
					this.database.parse(reader);
				}
			} catch (IOException e) {
				// Do not keep a partially loaded database around for the next call
				this.database = null;
				log.appendException(e);
				return false;
			}
		}

		// Find every signature in the newly added address range, in one pass over memory
		SignatureSearcher searcher = new SignatureSearcher(database.getSignatures());
		List<Finding> findings = searcher.search(program, set, monitor);

		// ...keep the most specific finding where several cover the same bytes...
		findings = FindingFilter.dropContained(findings);

		// ...and record each one in the program
		FindingMarkup markup = new FindingMarkup(program, log);
		markup.apply(findings, monitor);

		return true;
	}
	
	@Override
	public void analysisEnded(Program program) {
		// Drop the database and end the analysis
		this.database = null;
		super.analysisEnded(program);
	}
}
