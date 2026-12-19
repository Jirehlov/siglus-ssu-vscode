import { isAscii, isUtf8 } from 'node:buffer';
import { spawn } from 'node:child_process';
import { existsSync, statSync } from 'node:fs';
import * as https from 'node:https';
import * as os from 'node:os';
import * as path from 'node:path';
import * as vscode from 'vscode';
import { parseConstProfileCatalog, resolveConstProfile, type ConstProfileCatalog } from './constProfiles';
import {
	LanguageClient,
	type LanguageClientOptions,
	type ServerOptions,
	State,
	type Range as ProtocolRange,
	WorkDoneProgress,
	type WorkDoneProgressBegin,
	type WorkDoneProgressEnd,
	type WorkDoneProgressReport,
} from 'vscode-languageclient/node';

let client: LanguageClient | undefined;
let serverOutput: vscode.LogOutputChannel | undefined;
let installSiglusSsuJob: Promise<void> | undefined;
let installSiglusSsuScheduled = false;
let configuringInstalledPath = false;
const siglusEncodingJobs = new WeakSet<vscode.TextDocument>();
const SKIPPED_SIGLUS_SSU_VERSION_KEY = 'siglusSS.skippedSiglusSsuVersion';
const LSP_PROGRESS_REQUEST_METHODS = new Set([
	'textDocument/diagnostic',
	'textDocument/definition',
	'textDocument/documentSymbol',
	'textDocument/references',
	'textDocument/rename',
	'textDocument/semanticTokens/full',
]);
let lspProgressTokenCounter = 0;
const lspProgressStates = new Map<string, LspNotificationProgressState>();
const lspProgressDisposables = new Map<string, vscode.Disposable>();
let languageServerStatusItem: vscode.StatusBarItem | undefined;
let languageServerStatusTimer: NodeJS.Timeout | undefined;
let constProfileStatusItem: vscode.StatusBarItem | undefined;
let languageClientOperation: Promise<void> = Promise.resolve();
let languageServerGeneration = 0;
let isDeactivating = false;
let languageServerState: 'stopped' | 'starting' | 'running' | 'error' = 'stopped';
let runningConstProfile: number | string | undefined;
let runningCommandKey: string | undefined;
let constProfileCatalog: { commandKey: string; value: ConstProfileCatalog } | undefined;
let constProfilePickerJob: Promise<void> | undefined;
let loadingConstProfiles = false;
let readFlagController: ReadFlagController | undefined;

type ExtensionSettings = {
	configuredPath: string;
	serverExtraArgs: string[];
	constProfile: number | string | undefined;
	readFlagsMode: boolean;
	readSavPath: string;
	autoUpdateSiglusSsu: boolean;
};

type CommandSpec = {
	command: string;
	args: string[];
	cwd?: string;
};

type RunProcessOptions = {
	cwd?: string;
	token?: vscode.CancellationToken;
	stdoutOnly?: boolean;
	timeoutMs?: number;
	acceptedExitCodes?: readonly number[];
};

type LspWorkDoneProgress =
	| WorkDoneProgressBegin
	| WorkDoneProgressReport
	| WorkDoneProgressEnd;

type LspNotificationProgressState = {
	closed: boolean;
	progress?: vscode.Progress<{ increment?: number; message?: string }>;
	reportedPercentage: number;
	pending: LspWorkDoneProgress[];
	resolve?: () => void;
};

type SiglusEncoding = 'shiftjis' | 'utf8bom' | 'utf8' | 'utf16le' | 'utf16be';

type FlagItem = { index: number; read: boolean };
type FlagLocation = FlagItem & { ranges: ProtocolRange[] };
const SAVE_CHANGED_MESSAGE = 'The selected save has changed. Review the current flags and try again.';

type ReadFlagReport = {
	uri: string;
	version: number | null;
	status: string;
	message?: string;
	flagCount?: number | null;
	savedFlagCount?: number | null;
	readCount?: number | null;
	unreadCount?: number | null;
	mappingId?: string;
	saveRevision?: string;
};

type ReadFlagResponse = ReadFlagReport & {
	states?: string;
	items: FlagLocation[];
};

type FlagBoundary = { offset: number; position: vscode.Position; total: number; read: number };
type FlagFragment = { flag: FlagItem; range: vscode.Range; start: FlagBoundary; end: FlagBoundary };
type UnreadNavigation = 'first' | 'previous' | 'next' | 'last';

function partitionPoint<T>(items: readonly T[], before: (item: T) => boolean): number {
	let low = 0;
	let high = items.length;
	while (low < high) {
		const middle = Math.floor((low + high) / 2);
		if (before(items[middle])) {
			low = middle + 1;
		} else {
			high = middle;
		}
	}
	return low;
}

class ReadFlagIndex {
	private readonly items: FlagItem[] = [];
	private readonly fragments: FlagFragment[] = [];
	private readonly byFlag: FlagFragment[][];
	private readonly maxEnds: number[] = [];
	private readonly boundaries: FlagBoundary[];
	private unread?: FlagFragment[];
	private unreadBounds?: { first?: FlagItem; last?: FlagItem };
	decorations: vscode.Range[][] = [[], [], []];

	constructor(items: FlagLocation[], document: vscode.TextDocument, languageClient: LanguageClient) {
		type Event = FlagBoundary & { starts?: FlagFragment[] };
		const events = new Map<number, Event>();
		const boundary = (position: vscode.Position): Event => {
			const offset = document.offsetAt(position);
			let event = events.get(offset);
			if (!event) {
				event = { offset, position, total: 0, read: 0 };
				events.set(offset, event);
			}
			return event;
		};
		this.byFlag = items.map(() => []);
		for (const { index, read, ranges } of items) {
			const flag = { index, read };
			this.items.push(flag);
			for (const location of ranges) {
				const range = languageClient.protocol2CodeConverter.asRange(location);
				if (range.isEmpty) {
					continue;
				}
				const start = boundary(range.start);
				const end = boundary(range.end);
				start.total++;
				end.total--;
				if (flag.read) {
					start.read++;
					end.read--;
				}
				(start.starts ??= []).push({ flag, range, start, end });
			}
		}
		const ordered = [...events.values()].sort((a, b) => a.offset - b.offset);
		this.boundaries = ordered;
		let maxEnd = 0;
		for (const event of ordered) {
			if (!event.starts) {
				continue;
			}
			for (const fragment of event.starts) {
				this.fragments.push(fragment);
				this.byFlag[fragment.flag.index].push(fragment);
				maxEnd = Math.max(maxEnd, fragment.end.offset);
				this.maxEnds.push(maxEnd);
			}
			event.starts = undefined;
		}
		this.rebuild();
	}

	get unreadFlags(): { first?: FlagItem; last?: FlagItem } {
		if (!this.unreadBounds) {
			const first = this.items.find((flag) => !flag.read);
			let last = first;
			if (first) {
				for (let i = this.items.length - 1; i > first.index; i--) {
					if (!this.items[i].read) {
						last = this.items[i];
						break;
					}
				}
			}
			this.unreadBounds = { first, last };
		}
		return this.unreadBounds;
	}

	private rebuild(): void {
		this.unread = undefined;
		this.unreadBounds = undefined;
		const ranges: vscode.Range[][] = [[], [], []];
		let total = 0;
		let read = 0;
		let state = -1;
		let start: vscode.Position | undefined;
		for (const boundary of this.boundaries) {
			total += boundary.total;
			read += boundary.read;
			const next = total === 0 ? -1 : read === total ? 0 : read === 0 ? 1 : 2;
			if (next !== state) {
				if (start && state >= 0) {
					ranges[state].push(new vscode.Range(start, boundary.position));
				}
				state = next;
				start = boundary.position;
			}
		}
		this.decorations = ranges;
	}

	private change(index: number, read: boolean): boolean {
		const flag = this.items[index];
		if (flag.read === read) {
			return false;
		}
		flag.read = read;
		const delta = read ? 1 : -1;
		for (const { start, end } of this.byFlag[index]) {
			start.read += delta;
			end.read -= delta;
		}
		return true;
	}

	update(states: Buffer | { indices: readonly number[]; read: boolean }): void {
		let changed = false;
		if (Buffer.isBuffer(states)) {
			if (states.length !== this.items.length) {
				throw new Error('The saved flag count changed.');
			}
			for (let i = 0; i < states.length; i++) {
				if (this.change(i, states[i] !== 0)) {
					changed = true;
				}
			}
		} else {
			for (const index of states.indices) {
				if (this.change(index, states.read)) {
					changed = true;
				}
			}
		}
		if (changed) {
			this.rebuild();
		}
	}

	unreadRange(action: UnreadNavigation, cursor: number): vscode.Range | undefined {
		if (action === 'first' || action === 'last') {
			const first = action === 'first';
			const flag = first ? this.unreadFlags.first : this.unreadFlags.last;
			return flag && this.byFlag[flag.index].at(first ? 0 : -1)?.range;
		}
		this.unread ??= this.fragments.filter(({ flag }) => !flag.read);
		const previous = action === 'previous';
		const boundary = partitionPoint(this.unread, ({ start }) =>
			previous ? start.offset < cursor : start.offset <= cursor,
		);
		return this.unread[previous ? boundary - 1 : boundary]?.range;
	}

	flagsAt(document: vscode.TextDocument, selections: readonly vscode.Selection[]): FlagItem[] {
		const flags = new Set<FlagItem>();
		for (const selection of selections) {
			const start = document.offsetAt(selection.start);
			const end = document.offsetAt(selection.end);
			const first = partitionPoint(this.maxEnds, (offset) => offset <= start);
			for (let i = first; i < this.fragments.length; i++) {
				const fragment = this.fragments[i];
				if (selection.isEmpty ? fragment.start.offset > start : fragment.start.offset >= end) {
					break;
				}
				if (fragment.end.offset > start) {
					flags.add(fragment.flag);
				}
			}
		}
		return [...flags];
	}
}

type FlagView = { report: ReadFlagReport; index?: ReadFlagIndex };
type FlagJob = {
	verifySave?: boolean;
	timer?: NodeJS.Timeout;
	cancellation: vscode.CancellationTokenSource;
	promise?: Promise<FlagView | undefined>;
};

class ReadFlagController implements vscode.Disposable {
	private readonly decorations = ['read', 'unread', 'mixed'].map((state) =>
		vscode.window.createTextEditorDecorationType({
			backgroundColor: new vscode.ThemeColor(`siglusSS.${state}FlagBackground`),
			rangeBehavior: vscode.DecorationRangeBehavior.ClosedClosed,
		}),
	);
	private readonly status = vscode.window.createStatusBarItem('siglusSS.readFlags', vscode.StatusBarAlignment.Right, 99);
	private modeEnabled = vscode.workspace.getConfiguration('siglusSS').get<boolean>('readFlagsMode') === true;
	private readonly jobs = new Map<string, FlagJob>();
	private readonly views = new Map<string, FlagView>();
	private readonly painted = new WeakMap<vscode.TextEditor, vscode.Range[][]>();
	private readonly subscriptions: vscode.Disposable[];
	private connection: vscode.Disposable[] = [];
	private languageClient: LanguageClient | undefined;
	private savePath = '';
	private canSetReadFlag?: boolean;

	constructor() {
		this.status.name = 'SiglusSS Read Flags';
		this.status.command = 'siglusSS.readFlags';
		this.subscriptions = [
			vscode.window.onDidChangeActiveTextEditor(() => this.updateStatus()),
			vscode.window.onDidChangeVisibleTextEditors(() => this.syncVisible()),
			vscode.window.onDidChangeWindowState((state) => {
				if (state.focused && this.modeEnabled && this.savePath) {
					this.refresh();
				}
			}),
			vscode.workspace.onDidChangeTextDocument((event) => {
				if (event.contentChanges.length > 0) {
					this.sourceChanged(event.document, 250);
				}
			}),
			vscode.workspace.onDidSaveTextDocument((document) => {
				if (this.modeEnabled && isSceneDocument(document) &&
					vscode.window.visibleTextEditors.some((editor) => editor.document === document)) {
					this.refresh(document);
				}
			}),
			vscode.workspace.onDidCloseTextDocument((document) => {
				this.invalidate(document.uri.toString());
				if (this.modeEnabled && document.uri.fsPath.toLowerCase().endsWith('.inc')) {
					this.includeChanged(document.uri, 0);
				}
				this.updateStatus();
			}),
			vscode.workspace.onDidChangeConfiguration((event) => {
				if (event.affectsConfiguration('siglusSS.readFlagsMode') ||
					(this.modeEnabled && event.affectsConfiguration('siglusSS.readSavPath'))) {
					this.modeEnabled = vscode.workspace.getConfiguration('siglusSS').get<boolean>('readFlagsMode') === true;
					this.disconnect();
				}
			}),
		];
		this.updateStatus();
	}

	connect(languageClient: LanguageClient, savePath: string): void {
		this.disconnect();
		this.languageClient = languageClient;
		this.savePath = this.modeEnabled ? savePath : '';
		this.connection.push(languageClient.onDidChangeState((event) => {
			if (event.newState === State.Running) {
				this.refresh();
			} else {
				for (const uri of new Set([...this.jobs.keys(), ...this.views.keys()])) {
					this.invalidate(uri);
				}
				this.updateStatus();
			}
		}));
		if (this.savePath) {
			const watcher = vscode.workspace.createFileSystemWatcher(
				new vscode.RelativePattern(path.dirname(this.savePath), path.basename(this.savePath)),
			);
			const includes = vscode.workspace.createFileSystemWatcher('**/*.[iI][nN][cC]');
			this.connection.push(
				includes,
				includes.onDidChange((uri) => this.includeChanged(uri, 200)),
				includes.onDidCreate((uri) => this.includeChanged(uri, 200)),
				includes.onDidDelete((uri) => this.includeChanged(uri, 200)),
				watcher,
				watcher.onDidChange(() => this.refresh(undefined, 200)),
				watcher.onDidCreate(() => this.refresh(undefined, 200)),
				watcher.onDidDelete(() => this.refresh(undefined, 200)),
			);
		}
		this.refresh();
	}

	disconnect(): void {
		for (const subscription of this.connection) {
			subscription.dispose();
		}
		this.connection = [];
		this.languageClient = undefined;
		this.savePath = '';
		for (const uri of new Set([...this.jobs.keys(), ...this.views.keys()])) {
			this.invalidate(uri);
		}
		this.updateStatus();
	}

	private syncVisible(): void {
		const visible = new Set<string>();
		for (const editor of vscode.window.visibleTextEditors) {
			const uri = editor.document.uri.toString();
			const view = this.views.get(uri);
			this.paintEditor(editor, view?.index);
			if (!visible.has(uri) && !view && !this.jobs.has(uri) && this.modeEnabled && isSceneDocument(editor.document)) {
				this.refresh(editor.document);
			}
			visible.add(uri);
		}
		for (const uri of this.jobs.keys()) {
			if (!visible.has(uri)) {
				this.cancelJob(uri);
			}
		}
		for (const uri of this.views.keys()) {
			if (!visible.has(uri)) {
				this.views.delete(uri);
			}
		}
		this.updateStatus();
	}

	private sourceChanged(document: vscode.TextDocument, delay: number): void {
		if (!this.modeEnabled || !isSiglusDocument(document)) {
			return;
		}
		if (document.uri.fsPath.toLowerCase().endsWith('.inc')) {
			this.includeChanged(document.uri, delay);
		} else if (vscode.window.visibleTextEditors.some((editor) => editor.document === document)) {
			this.refresh(document, delay, true);
		}
	}

	private includeChanged(uri: vscode.Uri, delay: number): void {
		const directory = path.dirname(uri.fsPath);
		for (const document of new Set(vscode.window.visibleTextEditors.map((editor) => editor.document))) {
			if (path.relative(directory, path.dirname(document.uri.fsPath)) === '') {
				this.refresh(document, delay, true);
			}
		}
	}

	refresh(document?: vscode.TextDocument, delay = 0, sourceChanged = false, verifySave = false): void {
		if (!document) {
			for (const visible of new Set(vscode.window.visibleTextEditors.map((editor) => editor.document))) {
				this.refresh(visible, delay, false, true);
			}
			this.updateStatus();
			return;
		}
		const uri = document.uri.toString();
		verifySave ||= this.jobs.get(uri)?.verifySave === true;
		if (sourceChanged) {
			this.invalidate(uri);
		} else {
			this.cancelJob(uri);
		}
		if (
			!this.modeEnabled || !this.savePath || !this.languageClient?.isRunning() ||
			this.languageClient.initializeResult?.capabilities.experimental?.siglusReadFlags?.version !== 1 ||
			!isSceneDocument(document)
		) {
			return;
		}
		const job: FlagJob = { cancellation: new vscode.CancellationTokenSource(), verifySave };
		this.jobs.set(uri, job);
		job.timer = setTimeout(() => { void this.currentReport(document); }, delay);
		if (sourceChanged && vscode.window.activeTextEditor?.document === document) {
			this.updateStatus();
		}
	}

	private cancelJob(uri: string): void {
		const job = this.jobs.get(uri);
		if (job) {
			clearTimeout(job.timer);
			job.cancellation.cancel();
			job.cancellation.dispose();
			this.jobs.delete(uri);
		}
	}

	private invalidate(uri: string): void {
		this.cancelJob(uri);
		if (this.views.delete(uri)) {
			this.paint(uri);
		}
	}

	async showMenu(): Promise<void> {
		try {
			const selected = await vscode.window.showQuickPick([
				{
					label: this.modeEnabled ? 'Disable Read Flags Mode' : 'Enable Read Flags Mode',
					action: this.modeEnabled ? 'disable' : 'enable',
				},
				{ label: 'Select Read Save...', description: 'Choose or replace read.sav', action: 'select' },
			], {
				title: 'Read Flags',
				placeHolder: this.modeEnabled ? 'Read Flags mode is on' : 'Read Flags mode is off',
			});
			if (!selected) {
				return;
			}
			if (selected.action === 'select') {
				await selectReadSave();
				return;
			}
			const enabled = selected.action === 'enable';
			if (enabled && !getSettings().readSavPath && !(await selectReadSave())) {
				return;
			}
			await vscode.workspace.getConfiguration('siglusSS').update('readFlagsMode', enabled, configurationTarget());
		} catch (error) {
			void vscode.window.showErrorMessage(`Failed to configure read flags. ${toErrorMessage(error)}`);
		}
	}

	async sceneAction(action: UnreadNavigation | 'read' | 'unread', resource?: vscode.Uri): Promise<void> {
		const editor = vscode.window.activeTextEditor;
		if (!editor || !isSceneDocument(editor.document) ||
			(resource && resource.toString() !== editor.document.uri.toString())) {
			return;
		}
		if (!this.modeEnabled || !this.savePath) {
			void vscode.window.showInformationMessage('Enable Read Flags mode and select read.sav in the Read Flags status menu.');
			return;
		}
		const client = this.languageClient;
		if (!client?.isRunning()) {
			void vscode.window.showWarningMessage('The SiglusSS language server is not running.');
			return;
		}
		const capability = client.initializeResult?.capabilities.experimental?.siglusReadFlags;
		const supportsBatch = capability?.setReadFlags === true;
		const writing = action === 'read' || action === 'unread';
		if (capability?.version !== 1 || (writing && !supportsBatch && !capability.setReadFlag)) {
			void vscode.window.showWarningMessage('The configured siglus-ssu build does not support this read-flag action.');
			return;
		}
		const document = editor.document;
		const uri = document.uri.toString();
		const version = document.version;
		const selections = editor.selections;
		const cursor = document.offsetAt(editor.selection.active);
		const displayed = this.views.get(uri)?.report;
		if (writing && !this.jobs.get(uri)?.verifySave) {
			this.refresh(document, 0, false, true);
		}
		const view = await this.currentReport(document);
		if (!view || !this.isCurrent(editor, client, version) || this.views.get(uri) !== view ||
			selections.length !== editor.selections.length || selections.some((s, i) =>
				!s.anchor.isEqual(editor.selections[i].anchor) || !s.active.isEqual(editor.selections[i].active))) {
			return;
		}
		const { index, report } = view;
		if (!index) {
			void vscode.window.showWarningMessage(this.mappingMessage(report));
			return;
		}
		if (!writing) {
			const target = index.unreadRange(action, cursor);
			if (target) {
				editor.selection = new vscode.Selection(target.end, target.start);
				editor.revealRange(target, vscode.TextEditorRevealType.InCenterIfOutsideViewport);
			} else if (!index.unreadFlags.first) {
				void vscode.window.showInformationMessage(report.flagCount === 0
					? 'This scene has no read flags.' : 'All flags in this scene are marked as read.');
			} else if (action === 'previous' || action === 'next') {
				const side = action === 'previous' ? 'before' : 'after';
				void vscode.window.showInformationMessage(`There is no unread flag with a source location ${side} the cursor.`);
			} else {
				const flag = action === 'first' ? index.unreadFlags.first : index.unreadFlags.last;
				if (flag) {
					void vscode.window.showWarningMessage(`The ${action} unread flag (${flag.index}) has no precise source location.`);
				}
			}
			return;
		}
		if (displayed?.saveRevision !== undefined && displayed.saveRevision !== report.saveRevision) {
			void vscode.window.showWarningMessage(SAVE_CHANGED_MESSAGE);
			return;
		}
		const flags = index.flagsAt(document, selections);
		if (flags.length === 0) {
			void vscode.window.showInformationMessage(selections.some((selection) => !selection.isEmpty)
				? 'There are no read flags in the selection.'
				: 'There is no read flag at this position.');
			return;
		}
		let indices = flags.map((flag) => flag.index);
		if (flags.length > 1 && selections.length === 1 && selections[0].isEmpty) {
			flags.sort((a, b) => a.index - b.index);
			const choice = await vscode.window.showQuickPick(flags.map(({ index, read }) => ({
				label: 'Flag ' + index, description: read ? 'Read' : 'Unread', index,
			})), { title: 'Choose the flag to mark as ' + action });
			if (!choice || !this.isCurrent(editor, client, version) || this.views.get(uri)?.index !== index) {
				return;
			}
			if (!capability.checkSaveRevision && report.saveRevision) {
				this.refresh(document, 0, false, true);
				const verified = await this.currentReport(document);
				if (!verified || !this.isCurrent(editor, client, version) || verified.index !== index) {
					return;
				}
			}
			if (this.views.get(uri)?.report.saveRevision !== report.saveRevision) {
				void vscode.window.showWarningMessage(SAVE_CHANGED_MESSAGE);
				return;
			}
			indices = [choice.index];
		}
		if (!supportsBatch && indices.length > 1) {
			void vscode.window.showWarningMessage('Update siglus-ssu to mark multiple flags at once.');
			return;
		}
		const read = action === 'read';
		const method = supportsBatch ? 'siglus/setReadFlags' : 'siglus/setReadFlag';
		const target = supportsBatch ? { indices } : { index: indices[0] };
		try {
			const result = await client.sendRequest<ReadFlagReport & { previousRevision?: string }>(method, {
				textDocument: { uri, version }, mappingId: report.mappingId,
				...(capability.checkSaveRevision ? { saveRevision: report.saveRevision } : {}), ...target, read,
			});
			if (this.languageClient !== client || document.isClosed) {
				return;
			}
			const current = this.views.get(uri);
			if (result.status === 'matched' && document.version === version && result.version === version &&
				result.uri === uri && current?.index === index && result.mappingId === current.report.mappingId &&
				result.previousRevision === current.report.saveRevision) {
				this.cancelJob(uri);
				index.update({ indices, read });
				this.views.set(uri, { index, report: result });
				this.paint(uri, index);
				this.updateStatus();
			} else {
				if (result.status !== 'matched') {
					void vscode.window.showWarningMessage(this.mappingMessage(result));
				}
				this.refresh();
			}
		} catch (error) {
			void vscode.window.showErrorMessage('Failed to update read.sav. ' + toErrorMessage(error));
			this.refresh();
		}
	}

	private isCurrent(editor: vscode.TextEditor, client: LanguageClient, version: number): boolean {
		return vscode.window.activeTextEditor === editor && !editor.document.isClosed &&
			editor.document.version === version && this.languageClient === client && client.isRunning();
	}

	private currentReport(document: vscode.TextDocument): Promise<FlagView | undefined> {
		const uri = document.uri.toString();
		let job = this.jobs.get(uri);
		if (!job) {
			job = { cancellation: new vscode.CancellationTokenSource() };
			this.jobs.set(uri, job);
		}
		clearTimeout(job.timer);
		job.promise ??= this.request(document, job.cancellation, job.verifySave);
		return job.promise;
	}

	private async request(document: vscode.TextDocument, cancellation: vscode.CancellationTokenSource, verifySave = false): Promise<FlagView | undefined> {
		const languageClient = this.languageClient;
		const uri = document.uri.toString();
		const version = document.version;
		try {
			if (!languageClient || cancellation.token.isCancellationRequested) {
				return;
			}
			const previous = this.views.get(uri);
			const { items, states, ...report } = await languageClient.sendRequest<ReadFlagResponse>('siglus/readFlags', {
				textDocument: { uri }, mappingId: previous?.report.mappingId, saveRevision: previous?.report.saveRevision, verifySave,
			}, cancellation.token);
			if (this.jobs.get(uri)?.cancellation !== cancellation || document.isClosed ||
				document.version !== version || report.uri !== uri || report.version !== version) {
				return;
			}
			let index: ReadFlagIndex | undefined;
			if (report.status === 'matched') {
				if (previous?.index && report.mappingId && previous.report.mappingId === report.mappingId) {
					index = previous.index;
					if (states !== undefined) {
						index.update(Buffer.from(states, 'base64'));
					}
				} else {
					index = new ReadFlagIndex(items, document, languageClient);
				}
			}
			const view = { report, index };
			this.views.set(uri, view);
			this.paint(uri, index);
			return view;
		} catch (error) {
			if (!cancellation.token.isCancellationRequested && this.jobs.get(uri)?.cancellation === cancellation) {
				const failure = { report: { uri, version, status: 'requestFailed', message: toErrorMessage(error) } };
				this.views.set(uri, failure);
				this.paint(uri);
				getServerOutputChannel().warn('Read flags: ' + toErrorMessage(error));
				return failure;
			}
		} finally {
			if (this.jobs.get(uri)?.cancellation === cancellation) {
				this.jobs.delete(uri);
				cancellation.dispose();
				this.updateStatus();
			}
		}
	}

	private paint(uri: string, index?: ReadFlagIndex): void {
		for (const editor of vscode.window.visibleTextEditors) {
			if (editor.document.uri.toString() === uri) {
				this.paintEditor(editor, index);
			}
		}
	}

	private paintEditor(editor: vscode.TextEditor, index?: ReadFlagIndex): void {
		if (this.painted.get(editor) === index?.decorations) {
			return;
		}
		this.decorations.forEach((decoration, state) => editor.setDecorations(decoration, index?.decorations[state] ?? []));
		if (index) {
			this.painted.set(editor, index.decorations);
		} else {
			this.painted.delete(editor);
		}
	}

	private mappingMessage(report: ReadFlagReport | undefined): string {
		if (report?.status === 'saveChanged') {
			return SAVE_CHANGED_MESSAGE;
		}
		if (report?.status === 'sourceChanged') {
			return 'The source mapping changed. Try the command again.';
		}
		return report?.status === 'countMismatch'
			? `Flag count mismatch: source ${report.flagCount}, save ${report.savedFlagCount}. Saved states were not applied.`
			: report?.status === 'missingScene'
				? 'This scene has no saved entry. The engine initializes its flags as unread; no saved-state backgrounds are shown.'
				: report?.message ?? report?.status ?? 'No read-flag report is available.';
	}

	private updateStatus(): void {
		const capability = this.languageClient?.initializeResult?.capabilities.experimental?.siglusReadFlags;
		const writable = Boolean(this.modeEnabled && this.savePath && this.languageClient?.isRunning() &&
			capability?.version === 1 && (capability.setReadFlags || capability.setReadFlag));
		if (writable !== this.canSetReadFlag) {
			this.canSetReadFlag = writable;
			void vscode.commands.executeCommand('setContext', 'siglusSS.canSetReadFlag', writable);
		}
		const document = vscode.window.activeTextEditor?.document;
		if (!document || !isSceneDocument(document)) {
			this.status.hide();
			return;
		}
		const uri = document.uri.toString();
		const report = this.views.get(uri)?.report;
		if (!this.modeEnabled) {
			this.status.text = '$(book) Read Flags: Off';
			this.status.tooltip = 'Read Flags mode is off. The selected save path is kept.';
		} else if (!this.languageClient?.isRunning()) {
			this.status.text = '$(warning) Read Flags: Server stopped';
			this.status.tooltip = this.savePath;
		} else if (!this.savePath) {
			this.status.text = '$(book) Read Flags: Select save';
			this.status.tooltip = 'Choose read.sav to view saved flag details.';
		} else if (this.languageClient.initializeResult?.capabilities.experimental?.siglusReadFlags?.version !== 1) {
			this.status.text = '$(warning) Read Flags: Unsupported';
			this.status.tooltip = 'The configured siglus-ssu build does not support read-flag backgrounds.';
		} else if (this.jobs.has(uri)) {
			this.status.text = '$(sync~spin) Read Flags';
			this.status.tooltip = `Loading saved flags from ${this.savePath}`;
		} else if (report?.status === 'matched') {
			this.status.text = `$(book) Read Flags: ${report.readCount}/${report.flagCount}`;
			this.status.tooltip = `${this.savePath}\nRead: ${report.readCount}; unread: ${report.unreadCount}.\nDefault backgrounds: light blue = read; strong red = unread; violet = overlapping read and unread flags.\nHover the highlighted fragment for individual flag states. Right-click to jump to an unread flag or mark the flags in a selection.`;
		} else {
			this.status.text = `$(warning) Read Flags: ${report?.status ?? 'Unavailable'}`;
			this.status.tooltip = `${this.savePath}\n${this.mappingMessage(report)}`;
		}
		this.status.tooltip += '\nClick to enable or disable Read Flags mode, or select read.sav.';
		this.status.show();
	}

	dispose(): void {
		this.disconnect();
		for (const subscription of this.subscriptions) {
			subscription.dispose();
		}
		for (const decoration of this.decorations) {
			decoration.dispose();
		}
		this.status.dispose();
	}
}

function getServerOutputChannel(): vscode.LogOutputChannel {
	if (!serverOutput) {
		serverOutput = vscode.window.createOutputChannel('SiglusSS Language Server', {
			log: true,
		});
	}
	return serverOutput;
}

function getLanguageServerStatusItem(): vscode.StatusBarItem {
	if (!languageServerStatusItem) {
		languageServerStatusItem = vscode.window.createStatusBarItem(
			'siglusSS.languageServer',
			vscode.StatusBarAlignment.Left,
			90,
		);
		languageServerStatusItem.name = 'SiglusSS Language Server';
		languageServerStatusItem.command = 'siglusSS.restartLanguageServer';
	}
	return languageServerStatusItem;
}

function setLanguageServerStatus(text: string, tooltip: string, hideAfterMs?: number): void {
	clearTimeout(languageServerStatusTimer);
	const item = getLanguageServerStatusItem();
	item.text = text;
	item.tooltip = tooltip;
	item.show();
	if (hideAfterMs !== undefined) {
		languageServerStatusTimer = setTimeout(() => item.hide(), hideAfterMs);
	}
}

function getSettings(): ExtensionSettings {
	const config = vscode.workspace.getConfiguration('siglusSS');
	const profileSetting = config.inspect<number | null>('constProfile');
	const { profile, serverExtraArgs } = resolveConstProfile(
		profileSetting?.workspaceValue !== undefined ? profileSetting.workspaceValue : profileSetting?.globalValue,
		normalizeStringArray(config.get<unknown>('serverExtraArgs')),
	);
	const readFlagsMode = config.get<boolean>('readFlagsMode') === true;
	let readSavPath = config.get<string>('readSavPath')?.trim() ?? '';
	let legacyReadSav: string | undefined;
	const args: string[] = [];
	for (let index = 0; index < serverExtraArgs.length; index += 1) {
		const arg = serverExtraArgs[index];
		if (arg === '--') {
			args.push(...serverExtraArgs.slice(index));
			break;
		}
		if (arg === '--read-sav') {
			const value = serverExtraArgs[index + 1];
			const hasValue = Boolean(value && !value.startsWith('--'));
			if (!readSavPath) {
				if (readFlagsMode && !hasValue) {
					throw new Error('--read-sav requires a file path. Select read.sav from the Read Flags status menu or set siglusSS.readSavPath.');
				}
				if (readFlagsMode && legacyReadSav !== undefined) {
					throw new Error('--read-sav must be specified only once.');
				}
				legacyReadSav = hasValue && legacyReadSav === undefined ? value : '';
			}
			if (hasValue || value === '') {
				index += 1;
			}
		} else {
			args.push(arg);
		}
	}
	readSavPath ||= legacyReadSav ?? '';
	if (readFlagsMode && readSavPath) {
		readSavPath = expandConfiguredPath(readSavPath, true);
	}
	return {
		configuredPath: getConfiguredPath(),
		serverExtraArgs: args,
		constProfile: profile,
		readFlagsMode,
		readSavPath,
		autoUpdateSiglusSsu: config.get<boolean>('autoUpdateSiglusSsu') !== false,
	};
}

function getConfiguredPath(): string {
	return (vscode.workspace.getConfiguration('siglusSS').get<string>('siglusSsuPath') || 'siglus-ssu').trim() || 'siglus-ssu';
}

function currentConstProfile(): number | string | undefined {
	const settings = getSettings();
	if (typeof settings.constProfile === 'number') {
		return settings.constProfile;
	}
	const key = JSON.stringify(resolveCommandSpec(settings.configuredPath));
	return (runningCommandKey === key ? runningConstProfile : undefined) ?? settings.constProfile ??
		(constProfileCatalog?.commandKey === key ? constProfileCatalog.value.default : undefined);
}

async function queryConstProfiles(commandSpec: CommandSpec): Promise<ConstProfileCatalog> {
	const commandKey = JSON.stringify(commandSpec);
	constProfileCatalog = undefined;
	// --version exits without starting an LSP even if a future CLI accepts the probe value.
	const [validationOutput, helpOutput] = await Promise.all([
		runProcess(commandSpec.command, [...commandSpec.args, '--const-profile', '-1', '--version'], {
			cwd: commandSpec.cwd, acceptedExitCodes: [2], timeoutMs: 10000,
		}),
		runProcess(commandSpec.command, [...commandSpec.args, '--help'], {
			cwd: commandSpec.cwd, stdoutOnly: true, timeoutMs: 10000,
		}),
	]);
	const value = parseConstProfileCatalog(validationOutput, helpOutput);
	if (JSON.stringify(resolveCommandSpec(getConfiguredPath())) === commandKey) {
		constProfileCatalog = { commandKey, value };
		updateConstProfileStatus();
	}
	return value;
}

function getConstProfileStatusItem(): vscode.StatusBarItem {
	if (!constProfileStatusItem) {
		constProfileStatusItem = vscode.window.createStatusBarItem(
			'siglusSS.constProfile', vscode.StatusBarAlignment.Right, 100,
		);
		constProfileStatusItem.name = 'SiglusSS Const Profile';
		constProfileStatusItem.command = 'siglusSS.selectConstProfile';
	}
	return constProfileStatusItem;
}

function syncConstProfileVisibility(): void {
	const item = getConstProfileStatusItem();
	if (vscode.window.activeTextEditor?.document.languageId === 'siglusss') {
		item.show();
	} else {
		item.hide();
	}
}

function updateConstProfileStatus(): void {
	const item = getConstProfileStatusItem();
	try {
		const constProfile = currentConstProfile();
		const pending = languageServerState === 'starting' ||
			(languageServerState === 'running' && runningConstProfile !== constProfile);
		const icon = loadingConstProfiles ? 'sync~spin' : languageServerState === 'error' ? 'error' : pending ? 'sync~spin' : 'list-selection';
		item.text = `$(${icon}) SiglusSS: Profile ${constProfile ?? '?'}`;
		const status = loadingConstProfiles ? 'Loading available profile numbers...' : languageServerState === 'error'
			? 'Language server failed to start. Click to choose a profile; see the SiglusSS output for details.'
			: pending ? 'Applying profile...' : 'Click to select a const profile.';
		item.tooltip = constProfile === undefined
			? `Using the server's default profile. ${status}`
			: `Profile ${constProfile}\n${status}`;
	} catch (error) {
		item.text = '$(error) SiglusSS: Profile ?';
		item.tooltip = toErrorMessage(error);
	}
	syncConstProfileVisibility();
}

function selectConstProfile(): Promise<void> {
	if (!constProfilePickerJob) {
		constProfilePickerJob = showConstProfilePicker().finally(() => {
			constProfilePickerJob = undefined;
		});
	}
	return constProfilePickerJob;
}

async function showConstProfilePicker(): Promise<void> {
	const commandSpec = resolveCommandSpec(getConfiguredPath());
	let catalog: ConstProfileCatalog;
	loadingConstProfiles = true;
	updateConstProfileStatus();
	try {
		catalog = await queryConstProfiles(commandSpec);
	} catch (error) {
		void vscode.window.showErrorMessage(
			`Cannot read const profiles from siglus-ssu. Check the configured path, or enter a profile number in SiglusSS > Const Profile in Settings. ${toErrorMessage(error)}`,
		);
		return;
	} finally {
		loadingConstProfiles = false;
		updateConstProfileStatus();
	}
	let current: number | string | undefined;
	try {
		current = currentConstProfile();
	} catch {
		// Keep the picker available to repair an invalid setting or legacy argument.
	}
	const target = configurationTarget();
	const scope = target === vscode.ConfigurationTarget.Workspace ? 'workspace' : 'user settings';
	const profiles = [...catalog.profiles].sort((left, right) =>
		Number(right === current) - Number(left === current),
	);
	const selection = await vscode.window.showQuickPick<vscode.QuickPickItem & { profile: number }>(
		profiles.map((profile) => ({
			label: String(profile),
			description: profile === current ? 'Current' : undefined,
			profile,
		})),
		{
			title: 'SiglusSS: Select Const Profile',
			placeHolder: `Choose a profile number. Saves to ${scope} and restarts the language server.`,
		},
	);
	if (!selection || selection.profile === current) {
		return;
	}
	if (JSON.stringify(resolveCommandSpec(getConfiguredPath())) !== JSON.stringify(commandSpec)) {
		void vscode.window.showErrorMessage('The siglus-ssu path changed. Open the profile selector again.');
		return;
	}
	try {
		await vscode.workspace.getConfiguration('siglusSS').update('constProfile', selection.profile, target);
	} catch (error) {
		void vscode.window.showErrorMessage(`Failed to save SiglusSS const profile. ${toErrorMessage(error)}`);
	}
}

function normalizeStringArray(value: unknown): string[] {
	return Array.isArray(value) ? value.filter((item): item is string => typeof item === 'string') : [];
}

function stripWrappingQuotes(value: string): string {
	let current = value.trim();
	while (
		current.length >= 2 &&
		((current.startsWith('"') && current.endsWith('"')) ||
			(current.startsWith("'") && current.endsWith("'")))
	) {
		current = current.slice(1, -1).trim();
	}
	return current;
}

function expandConfiguredPath(rawValue: string, resolveFilename = false): string {
	const workspacePath = vscode.workspace.workspaceFolders?.[0]?.uri.fsPath;
	const workspaceBaseName = workspacePath ? path.basename(workspacePath) : undefined;
	let value = stripWrappingQuotes(rawValue);
	value = value.replace(/\$\{workspaceFolder\}/g, () => workspacePath ?? '${workspaceFolder}');
	value = value.replace(/\$\{workspaceFolderBasename\}/g, () => workspaceBaseName ?? '${workspaceFolderBasename}');
	value = value.replace(/\$\{userHome\}/g, os.homedir());
	value = value.replace(/\$\{env:([^}]+)\}/g, (_, name: string) => process.env[name] ?? `\${env:${name}}`);
	value = stripWrappingQuotes(value);
	if (value.startsWith('~')) {
		value = path.join(os.homedir(), value.slice(1));
	}
	const looksLikePath =
		value.includes('/') ||
		value.includes('\\') ||
		value.startsWith('.') ||
		/^[A-Za-z]:/.test(value);
	if (resolveFilename || (looksLikePath && workspacePath && !path.isAbsolute(value))) {
		value = path.resolve(workspacePath ?? process.cwd(), value);
	}
	return value;
}

function looksLikeDirectory(value: string): boolean {
	try {
		return statSync(value, { throwIfNoEntry: false })?.isDirectory() ?? false;
	} catch {
		return false;
	}
}

function resolveCommandSpec(configuredPath: string): CommandSpec {
	const expanded = expandConfiguredPath(configuredPath);
	if (looksLikeDirectory(expanded)) {
		return {
			command: 'uv',
			args: ['run', 'siglus-ssu'],
			cwd: expanded,
		};
	}
	return {
		command: expanded,
		args: [],
	};
}

function isSceneDocument(document: vscode.TextDocument): boolean {
	return isSiglusDocument(document) && document.uri.fsPath.toLowerCase().endsWith('.ss');
}

function isSiglusDocument(document: vscode.TextDocument): boolean {
	return document.uri.scheme === 'file' && !document.isUntitled && document.languageId === 'siglusss';
}

function supportsEncodingDetection(document: vscode.TextDocument): boolean {
	return isSiglusDocument(document) ||
		(document.uri.scheme === 'file' && !document.isUntitled && document.languageId === 'siglus-gameexe' &&
			/^gameexe\.ini$/i.test(path.basename(document.uri.fsPath)));
}

function suspiciousTextScore(text: string): number {
	let score = 0;
	for (const char of text) {
		const code = char.charCodeAt(0);
		if (code < 32 && char !== '\n' && char !== '\t') {
			score += 2;
			continue;
		}
		if (code >= 0x80 && code <= 0x9f) {
			score += 2;
			continue;
		}
		if (code >= 0xe000 && code <= 0xf8ff) {
			score += 2;
			continue;
		}
		if (code >= 0xff61 && code <= 0xff9f) {
			score += 1;
		}
	}
	return score;
}

async function canEncodeText(text: string, encoding: string): Promise<boolean> {
	const bytes = await vscode.workspace.encode(text, { encoding });
	return await vscode.workspace.decode(bytes, { encoding }) === text;
}

async function detectSiglusEncoding(file: Uint8Array): Promise<SiglusEncoding | undefined> {
	if ((file[0] === 0xff && file[1] === 0xfe && file[2] === 0 && file[3] === 0) ||
		(file[0] === 0 && file[1] === 0 && file[2] === 0xfe && file[3] === 0xff)) {
		return undefined;
	}
	if (file[0] === 0xff && file[1] === 0xfe) {
		return 'utf16le';
	}
	if (file[0] === 0xfe && file[1] === 0xff) {
		return 'utf16be';
	}
	const utf8 = isUtf8(file);
	if (file[0] === 0xef && file[1] === 0xbb && file[2] === 0xbf) {
		return utf8 ? 'utf8bom' : undefined;
	}
	if (!utf8) {
		return 'shiftjis';
	}
	const eof = file.indexOf(0x1a);
	const bytes = eof < 0 ? file : file.subarray(0, eof);
	if (isAscii(bytes)) {
		return 'utf8';
	}
	const shiftJis = await vscode.workspace.decode(bytes, { encoding: 'shiftjis' });
	if (shiftJis.includes('\ufffd')) {
		return 'utf8';
	}
	const text = Buffer.from(bytes.buffer, bytes.byteOffset, bytes.byteLength).toString('utf8');
	if (suspiciousTextScore(text) <= suspiciousTextScore(shiftJis)) {
		return 'utf8';
	}
	return await canEncodeText(text, 'shiftjis') ? 'shiftjis' : 'utf8';
}

async function readSiglusEncoding(uri: vscode.Uri, current?: string): Promise<SiglusEncoding | undefined> {
	const file = await vscode.workspace.fs.readFile(uri);
	const desired = await detectSiglusEncoding(file);
	if (desired && desired !== current && desired !== 'utf8' && desired !== 'utf8bom') {
		const text = await vscode.workspace.decode(file, { encoding: desired });
		const encoded = await vscode.workspace.encode(text, { encoding: desired });
		if (Buffer.compare(file, encoded) !== 0) {
			return undefined;
		}
	}
	return desired;
}

async function ensureSiglusEncoding(document: vscode.TextDocument): Promise<void> {
	if (!supportsEncodingDetection(document) || document.isDirty || siglusEncodingJobs.has(document)) {
		return;
	}
	const { version, encoding } = document;
	siglusEncodingJobs.add(document);
	try {
		const desired = await readSiglusEncoding(document.uri, encoding);
		if (desired && desired !== encoding && !document.isClosed && !document.isDirty &&
			document.version === version && document.encoding === encoding && supportsEncodingDetection(document)) {
			await vscode.workspace.openTextDocument(document.uri, { encoding: desired });
		}
	} catch (error) {
		getServerOutputChannel().warn(`Cannot detect encoding for ${document.uri.fsPath}: ${toErrorMessage(error)}`);
	} finally {
		siglusEncodingJobs.delete(document);
	}
}

async function validateRenameEncoding(edit: vscode.WorkspaceEdit, newName: string, token: vscode.CancellationToken): Promise<void> {
	const open = new Map(vscode.workspace.textDocuments.map((document) =>
		[document.uri.toString(), { document, version: document.version, encoding: document.encoding }] as const,
	));
	const targets = [];
	const checked = new Set<string>();
	for (const [uri] of edit.entries()) {
		if (token.isCancellationRequested) {
			return;
		}
		let target = open.get(uri.toString());
		if (target && siglusEncodingJobs.has(target.document)) {
			throw new Error(`Encoding detection is still in progress for ${uri.fsPath}. Retry the rename in a moment.`);
		}
		if (!target) {
			const encoding = await readSiglusEncoding(uri);
			if (token.isCancellationRequested) {
				return;
			}
			if (!encoding) {
				throw new Error(`Cannot safely determine the encoding of ${uri.fsPath}. Open the file and check its encoding before renaming.`);
			}
			const document = await vscode.workspace.openTextDocument(uri, { encoding });
			if (document.isDirty || document.encoding !== encoding) {
				throw new Error(`The document or encoding changed while preparing the rename. Check ${uri.fsPath} and try again.`);
			}
			target = { document, version: document.version, encoding };
		}
		targets.push(target);
		const { document, encoding } = target;
		if (!checked.has(encoding)) {
			if (!(await canEncodeText(newName, encoding))) {
				throw new Error(`The new name cannot be saved as ${encoding} in ${uri.fsPath}. Choose another name or convert the file to UTF-8 first.`);
			}
			checked.add(encoding);
		}
		if (document.isDirty && !(await canEncodeText(document.getText(), encoding))) {
			throw new Error(`Unsaved changes in ${uri.fsPath} cannot be saved as ${encoding}. Check the file encoding before renaming.`);
		}
	}
	for (const { document, version, encoding } of targets) {
		if (document.isClosed || document.version !== version || document.encoding !== encoding) {
			throw new Error(`The document or encoding changed while preparing the rename. Check ${document.uri.fsPath} and try again.`);
		}
	}
}

async function startLanguageClient(generation: number): Promise<void> {
	const outputChannel = getServerOutputChannel();
	const settings = getSettings();
	languageServerState = 'starting';
	updateConstProfileStatus();
	setLanguageServerStatus(
		'$(sync~spin) SiglusSS LSP',
		'Starting SiglusSS language server...',
	);
	const commandSpec = resolveCommandSpec(settings.configuredPath);
	setLanguageServerStatus(
		'$(sync~spin) SiglusSS LSP',
		`Checking ${[commandSpec.command, ...commandSpec.args, '-lsp'].join(' ')}`,
	);
	let catalog: ConstProfileCatalog | undefined;
	try {
		catalog = await queryConstProfiles(commandSpec);
	} catch (error) {
		await runProcess(commandSpec.command, [...commandSpec.args, '--version'], {
			cwd: commandSpec.cwd,
			timeoutMs: 10000,
		});
		outputChannel.appendLine(`Const profile discovery unavailable: ${toErrorMessage(error)}`);
	}
	if (generation !== languageServerGeneration) {
		return;
	}
	if (catalog && typeof settings.constProfile === 'number' && !catalog.profiles.includes(settings.constProfile)) {
		throw new Error(`Const profile ${settings.constProfile} is no longer available. Use SiglusSS: Select Const Profile to choose an available number.`);
	}
	const profileArgs = settings.constProfile === undefined ? [] : ['--const-profile', String(settings.constProfile)];
	if (typeof settings.constProfile === 'string') {
		await runProcess(commandSpec.command, [...commandSpec.args, ...profileArgs, '--version'], {
			cwd: commandSpec.cwd, timeoutMs: 10000,
		});
		if (generation !== languageServerGeneration) {
			return;
		}
	}
	const readSavPath = settings.readFlagsMode ? settings.readSavPath : '';
	const serverOptions: ServerOptions = {
		command: commandSpec.command,
		args: [...commandSpec.args, ...profileArgs, '-lsp',
			...(readSavPath ? ['--read-sav', readSavPath] : []), ...settings.serverExtraArgs],
		options: commandSpec.cwd ? { cwd: commandSpec.cwd } : undefined,
	};
	const clientOptions: LanguageClientOptions = {
		// Settings take effect through CLI arguments and a restart. Configuration
		// synchronization would send notifications while the old client is stopping.
		documentSelector: [{ scheme: 'file', language: 'siglusss' }],
		outputChannel,
		middleware: {
			async provideRenameEdits(document, position, newName, token, next) {
				const edit = await next(document, position, newName, token);
				if (!edit || token.isCancellationRequested || generation !== languageServerGeneration) {
					return;
				}
				await validateRenameEncoding(edit, newName, token);
				return token.isCancellationRequested || generation !== languageServerGeneration ? undefined : edit;
			},
			async sendRequest(type, params, token, next) {
				const method = requestMethodName(type);
				if (!canAttachWorkDoneToken(method, params)) {
					return next(type, params, token);
				}
				const workDoneToken = nextLspProgressToken(method);
				registerLspNotificationProgress(workDoneToken);
				try {
					return await next(type, { ...params, workDoneToken }, token);
				} finally {
					setTimeout(() => finishLspNotificationProgress(workDoneToken), 1000);
				}
			},
		},
	};
	client = new LanguageClient(
		'siglusSS',
		'SiglusSS Language Server',
		serverOptions,
		clientOptions,
	);
	setLanguageServerStatus(
		'$(sync~spin) SiglusSS LSP',
		'Connecting to SiglusSS language server...',
	);
	await client.start();
	if (generation !== languageServerGeneration) {
		return;
	}
	readFlagController?.connect(client, readSavPath);
	const activeProfile = client.initializeResult?.capabilities.experimental?.siglusConstProfile;
	runningConstProfile = Number.isSafeInteger(activeProfile) && activeProfile >= 0
		? activeProfile : settings.constProfile ?? catalog?.default;
	runningCommandKey = JSON.stringify(commandSpec);
	languageServerState = 'running';
	updateConstProfileStatus();
	setLanguageServerStatus(
		'$(check) SiglusSS LSP',
		'SiglusSS language server is running. Click to restart.',
		4000,
	);
}

async function stopLanguageClient(): Promise<void> {
	const current = client;
	readFlagController?.disconnect();
	clearLspNotificationProgress();
	setLanguageServerStatus(
		'$(sync~spin) SiglusSS LSP',
		'Stopping SiglusSS language server...',
	);
	try {
		while (current?.state === State.Starting) {
			await current.start().catch((error) => getServerOutputChannel().warn(toErrorMessage(error)));
		}
		if (current?.isRunning()) {
			await current.stop();
		}
	} finally {
		client = undefined;
		runningConstProfile = undefined;
		runningCommandKey = undefined;
		languageServerState = 'stopped';
		updateConstProfileStatus();
		languageServerStatusItem?.hide();
	}
}

function toErrorMessage(error: unknown): string {
	if (error instanceof Error) {
		return error.message;
	}
	return String(error);
}

function isMissingCommandError(error: unknown): boolean {
	const message = toErrorMessage(error);
	return (
		/\bENOENT\b/i.test(message) ||
		/\bnot recognized\b/i.test(message) ||
		/\bnot found\b/i.test(message) ||
		/\bno such file or directory\b/i.test(message) ||
		/\bfailed to spawn\b/i.test(message)
	);
}

function configurationTarget(): vscode.ConfigurationTarget {
	return vscode.workspace.workspaceFile || vscode.workspace.workspaceFolders?.length
		? vscode.ConfigurationTarget.Workspace
		: vscode.ConfigurationTarget.Global;
}

async function selectReadSave(): Promise<boolean> {
	const selected = await vscode.window.showOpenDialog({
		canSelectFiles: true,
		canSelectFolders: false,
		canSelectMany: false,
		openLabel: 'Select Read Save',
		title: 'Select the game\'s read.sav',
		filters: { 'Siglus save files': ['sav'] },
	});
	if (selected?.[0]) {
		try {
			await vscode.workspace.getConfiguration('siglusSS').update('readSavPath', selected[0].fsPath, configurationTarget());
			return true;
		} catch (error) {
			void vscode.window.showErrorMessage(`Failed to save the read.sav path. ${toErrorMessage(error)}`);
		}
	}
	return false;
}

function nextLspProgressToken(method: string): string {
	lspProgressTokenCounter += 1;
	return `siglusSS:${method}:${Date.now()}:${lspProgressTokenCounter}`;
}

function requestMethodName(type: unknown): string {
	if (typeof type === 'string') {
		return type;
	}
	if (type && typeof type === 'object' && 'method' in type) {
		const method = (type as { method?: unknown }).method;
		return typeof method === 'string' ? method : '';
	}
	return '';
}

function canAttachWorkDoneToken(method: string, params: unknown): params is Record<string, unknown> {
	return (
		LSP_PROGRESS_REQUEST_METHODS.has(method) &&
		params !== null &&
		typeof params === 'object' &&
		!Array.isArray(params) &&
		!Object.hasOwn(params, 'workDoneToken')
	);
}

function createLspNotificationProgress(token: string, params: WorkDoneProgressBegin): void {
	const state: LspNotificationProgressState = {
		closed: false,
		reportedPercentage: 0,
		pending: [params],
	};
	lspProgressStates.set(token, state);
	void Promise.resolve(
		vscode.window.withProgress(
			{
				location: vscode.ProgressLocation.Notification,
				title: params.title || 'SiglusSS',
				cancellable: false,
			},
			async (progress) => {
				state.progress = progress;
				for (const item of state.pending.splice(0)) {
					reportLspNotificationProgress(state, item);
				}
				if (state.closed) {
					return;
				}
				await new Promise<void>((resolve) => {
					state.resolve = resolve;
				});
			},
		),
	)
		.finally(() => {
			lspProgressStates.delete(token);
		});
}

function reportLspNotificationProgress(
	state: LspNotificationProgressState,
	params: LspWorkDoneProgress,
): void {
	if (!state.progress) {
		state.pending.push(params);
		return;
	}
	if (params.kind === 'end') {
		if (params.message) {
			state.progress.report({ message: params.message });
		}
		return;
	}
	const message = params.message;
	if (typeof params.percentage === 'number') {
		const percentage = Math.max(0, Math.min(100, params.percentage));
		const increment = Math.max(0, percentage - state.reportedPercentage);
		state.reportedPercentage += increment;
		state.progress.report({ message, increment });
		return;
	}
	state.progress.report({ message });
}

function handleLspNotificationProgress(
	token: string,
	params: LspWorkDoneProgress,
): void {
	if (params.kind === 'begin') {
		createLspNotificationProgress(token, params);
		return;
	}
	const state = lspProgressStates.get(token);
	if (!state) {
		return;
	}
	reportLspNotificationProgress(state, params);
	if (params.kind === 'end') {
		finishLspNotificationProgress(token);
	}
}

function finishLspNotificationProgress(token: string): void {
	const state = lspProgressStates.get(token);
	if (state && !state.closed) {
		state.closed = true;
		state.resolve?.();
	}
	lspProgressDisposables.get(token)?.dispose();
	lspProgressDisposables.delete(token);
}

function registerLspNotificationProgress(token: string): void {
	if (!client) {
		return;
	}
	lspProgressDisposables.set(
		token,
		client.onProgress(WorkDoneProgress.type, token, (params) => {
			handleLspNotificationProgress(token, params);
		}),
	);
}

function clearLspNotificationProgress(): void {
	for (const token of [...lspProgressDisposables.keys()]) {
		finishLspNotificationProgress(token);
	}
}

async function runProcess(
	command: string,
	args: string[],
	options: RunProcessOptions = {},
): Promise<string> {
	const outputChannel = getServerOutputChannel();
	const label = [command, ...args].join(' ');
	outputChannel.appendLine('');
	outputChannel.appendLine(`> ${label}`);
	return new Promise<string>((resolve, reject) => {
		if (options.token?.isCancellationRequested) {
			reject(new vscode.CancellationError());
			return;
		}
		let output = '';
		let stdout = '';
		let finished = false;
		let timeout: ReturnType<typeof setTimeout> | undefined;
		let cancellationDisposable: vscode.Disposable | undefined;
		const child = spawn(command, args, {
			cwd: options.cwd,
			windowsHide: true,
		});
		const finish = (callback: () => void) => {
			if (finished) {
				return;
			}
			finished = true;
			if (timeout !== undefined) {
				clearTimeout(timeout);
			}
			cancellationDisposable?.dispose();
			callback();
		};
		const cancel = () => {
			finish(() => {
				child.kill();
				reject(new vscode.CancellationError());
			});
		};
		cancellationDisposable = options.token?.onCancellationRequested(cancel);
		if (options.timeoutMs !== undefined) {
			timeout = setTimeout(() => finish(() => {
				child.kill();
				reject(new Error(`Timed out while running ${label}.`));
			}), options.timeoutMs);
		}
		child.stdout.setEncoding('utf8').on('data', (text: string) => {
			stdout += text;
			output += text;
			outputChannel.append(text);
		});
		child.stderr.setEncoding('utf8').on('data', (text: string) => {
			output += text;
			outputChannel.append(text);
		});
		child.on('error', (error) => {
			finish(() => reject(error));
		});
		child.on('close', (code) => {
			finish(() => {
				if (code === 0 || (code !== null && options.acceptedExitCodes?.includes(code))) {
					resolve(options.stdoutOnly ? stdout : output);
					return;
				}
				const detail = output.trim();
				reject(
					new Error(
						`${label} exited with code ${code ?? 'unknown'}${detail ? `: ${detail}` : '.'}`,
					),
				);
			});
		});
	});
}

type UpdateTarget = { command: string; currentVersion: string; latestVersion: string };

async function resolveInstaller(token: vscode.CancellationToken, update?: UpdateTarget): Promise<[string, string]> {
	const code = [
		'import json, os, shutil, sys, sysconfig',
		'name = "siglus-ssu.exe" if sys.platform == "win32" else "siglus-ssu"',
		'script = os.path.join(sysconfig.get_path("scripts"), name)',
		'if len(sys.argv) > 1:',
		'    target = shutil.which(sys.argv[1])',
		'    if not target:',
		'        sys.exit(0)',
		'    if os.path.isfile(target + ".__target__") and os.path.isfile(target + ".__script__.py"):',
		'        with open(target + ".__target__", encoding="utf-8-sig") as stream:',
		'            if os.path.normcase(stream.read().strip()) != os.path.normcase(sys.executable):',
		'                sys.exit(0)',
		'    elif not os.path.isfile(script) or not os.path.samefile(target, script):',
		'        sys.exit(0)',
		'    from importlib.metadata import version',
		'    if version("siglus-ssu") != sys.argv[2]:',
		'        sys.exit(0)',
		'print(json.dumps([sys.executable, script]))',
	].join('\n');
	const args = ['-c', code];
	const candidates = ['python', 'python3'];
	if (update) {
		args.push(update.command, update.currentVersion);
		if (path.isAbsolute(update.command)) {
			const directory = path.dirname(update.command);
			const python = path.join(directory, process.platform === 'win32' ? 'python.exe' : 'python');
			if (existsSync(python)) {
				candidates.unshift(python);
			}
		}
	}
	for (const command of candidates) {
		try {
			const output = await runProcess(command, args, { token, stdoutOnly: true, timeoutMs: 10000 });
			if (output.trim()) {
				return JSON.parse(output) as [string, string];
			}
		} catch (error) {
			if (!isMissingCommandError(error)) {
				throw error;
			}
		}
	}
	throw new Error(update
		? 'Cannot verify the Python environment for ' + update.command + '. Update it manually in its own environment.'
		: 'Python was not found. Install Python or set the siglus-ssu path.');
}

async function runningSiglusSsuVersion(command: string): Promise<string | undefined> {
	const version = client?.initializeResult?.serverInfo?.version;
	if (version && version !== 'unknown') {
		return version;
	}
	const output = await runProcess(command, ['--version'], { timeoutMs: 10000 });
	return parseSiglusSsuVersion(output);
}

function parseSiglusSsuVersion(output: string): string | undefined {
	const match = output.match(
		/\bsiglus-ssu(?:\.exe)?\s+([0-9]+(?:\.[0-9]+){1,3}(?:[-+][^\s]+)?)/i,
	);
	return match?.[1];
}

function versionParts(version: string): number[] {
	return version
		.split(/[.+-]/)
		.slice(0, 4)
		.map((part) => {
			const match = part.match(/^\d+/);
			return match ? Number(match[0]) : 0;
		});
}

function compareVersions(left: string, right: string): number {
	const leftParts = versionParts(left);
	const rightParts = versionParts(right);
	const count = Math.max(leftParts.length, rightParts.length);
	for (let index = 0; index < count; index += 1) {
		const diff = (leftParts[index] ?? 0) - (rightParts[index] ?? 0);
		if (diff !== 0) {
			return diff;
		}
	}
	return 0;
}

function isSiglusSsuAutoUpdateTarget(
	settings: ExtensionSettings,
	commandSpec: CommandSpec,
): boolean {
	if (!settings.autoUpdateSiglusSsu || commandSpec.cwd) {
		return false;
	}
	const configuredPath = stripWrappingQuotes(settings.configuredPath);
	if (!configuredPath || configuredPath === 'siglus-ssu') {
		return true;
	}
	return /^siglus-ssu(?:\.exe)?$/i.test(path.basename(commandSpec.command));
}

function fetchText(url: string): Promise<string> {
	return new Promise((resolve, reject) => {
		const request = https.get(
			url,
			{
				headers: {
					'User-Agent': 'siglus-ssu-vscode',
				},
			},
			(response) => {
				if ((response.statusCode ?? 0) < 200 || (response.statusCode ?? 0) >= 300) {
					response.resume();
					reject(
						new Error(`HTTP ${response.statusCode ?? 'unknown'} while requesting ${url}`),
					);
					return;
				}
				let data = '';
				response.setEncoding('utf8');
				response.on('data', (chunk: string) => {
					data += chunk;
				});
				response.on('end', () => resolve(data));
			},
		);
		request.setTimeout(10000, () => {
			request.destroy(new Error(`Timed out while requesting ${url}`));
		});
		request.on('error', reject);
	});
}

async function fetchLatestSiglusSsuVersion(): Promise<string | undefined> {
	const text = await fetchText('https://pypi.org/pypi/siglus-ssu/json');
	const data = JSON.parse(text) as { info?: { version?: unknown } };
	return typeof data.info?.version === 'string' ? data.info.version : undefined;
}

async function checkSiglusSsuUpdateWithProgress(context: vscode.ExtensionContext): Promise<void> {
	try {
		const settings = getSettings();
		const commandSpec = resolveCommandSpec(settings.configuredPath);
		if (!isSiglusSsuAutoUpdateTarget(settings, commandSpec) || !client?.isRunning() ||
			runningCommandKey !== JSON.stringify(commandSpec)) {
			return;
		}
		const running = client;
		const currentVersion = await runningSiglusSsuVersion(commandSpec.command);
		if (!currentVersion) {
			return;
		}
		const query = fetchLatestSiglusSsuVersion();
		vscode.window.setStatusBarMessage('$(sync~spin) Checking for siglus-ssu updates...', query);
		const latestVersion = await query;
		if (client !== running || !running.isRunning() || !latestVersion || compareVersions(latestVersion, currentVersion) <= 0) {
			return;
		}
		if (context.globalState.get<string>(SKIPPED_SIGLUS_SSU_VERSION_KEY) === latestVersion) {
			return;
		}
		const action = await vscode.window.showInformationMessage(
			`siglus-ssu ${latestVersion} is available. Current version: ${currentVersion}.`,
			'Update siglus-ssu',
			'Skip this version',
		);
		if (action === 'Update siglus-ssu') {
			await installSiglusSsuWithProgress({ command: commandSpec.command, currentVersion, latestVersion });
		} else if (action === 'Skip this version') {
			await context.globalState.update(SKIPPED_SIGLUS_SSU_VERSION_KEY, latestVersion);
		}
	} catch (error) {
		getServerOutputChannel().appendLine(
			`siglus-ssu update check failed: ${toErrorMessage(error)}`,
		);
	}
}

async function promptForSiglusSsuPath(): Promise<void> {
	const current = getSettings().configuredPath;
	const value = await vscode.window.showInputBox({
		title: 'SiglusSS Path',
		prompt: 'Enter the siglus-ssu executable path, or a uv project root directory.',
		value: current,
		ignoreFocusOut: true,
	});
	if (!value) {
		return;
	}
	await vscode.workspace
		.getConfiguration('siglusSS')
		.update('siglusSsuPath', value.trim(), configurationTarget());
}

async function installSiglusSsuWithProgress(update?: UpdateTarget): Promise<void> {
	if (installSiglusSsuJob) {
		return installSiglusSsuJob;
	}
	const outputChannel = getServerOutputChannel();
	const statusBarItem = vscode.window.createStatusBarItem(
		'siglusSS.setup',
		vscode.StatusBarAlignment.Left,
		100,
	);
	statusBarItem.name = 'SiglusSS Setup';
	statusBarItem.tooltip = 'Setting up siglus-ssu';
	installSiglusSsuJob = (async () => {
		let installed = false;
		try {
			statusBarItem.text = '$(sync~spin) Setting up siglus-ssu';
			statusBarItem.show();
			const [python, script] = await vscode.window.withProgress(
				{
					location: vscode.ProgressLocation.Notification,
					title: 'Checking the Python environment for siglus-ssu...',
					cancellable: true,
				},
				async (_progress, token) => {
					const installer = await resolveInstaller(token, update);
					if (token.isCancellationRequested) {
						throw new vscode.CancellationError();
					}
					return installer;
				},
			);
			if (resolveCommandSpec(getConfiguredPath()).command !== (update?.command ?? 'siglus-ssu')) {
				throw new Error('The configured siglus-ssu path changed. Try again.');
			}
			const ready = await vscode.window.withProgress(
				{
					location: vscode.ProgressLocation.Notification,
					title: 'Setting up siglus-ssu',
					cancellable: false,
				},
				async (progress) => {
					const reportProgress = (message: string, increment: number) => {
						statusBarItem.text = `$(sync~spin) ${message}`;
						statusBarItem.tooltip = `SiglusSS setup: ${message}`;
						progress.report({ message, increment });
					};
					const restarted = await restartLanguageClientProcess(async () => {
						reportProgress('Installing package...', 10);
						await runProcess(python, ['-m', 'pip', 'install', '-U', 'siglus-ssu']);
						installed = true;
						if (!update && existsSync(script) && getConfiguredPath() === 'siglus-ssu') {
							configuringInstalledPath = true;
							try {
								await vscode.workspace.getConfiguration('siglusSS').update('siglusSsuPath', script, configurationTarget());
							} finally {
								configuringInstalledPath = false;
							}
						}
						reportProgress('Restarting language server...', 75);
					});
					if (!restarted) {
						return false;
					}
					if (update) {
						const version = await runningSiglusSsuVersion(update.command);
						if (resolveCommandSpec(getConfiguredPath()).command !== update.command ||
							!version || compareVersions(version, update.latestVersion) < 0) {
							throw new Error('The configured language server did not start with the requested version ' + update.latestVersion + '.');
						}
					}
					reportProgress('Ready.', 15);
					return true;
				},
			);
			if (ready) {
				void vscode.window.showInformationMessage('siglus-ssu installed and the language server was restarted.');
			}
		} catch (error) {
			if (error instanceof vscode.CancellationError) {
				void vscode.window.showWarningMessage('SiglusSS setup cancelled.');
				return;
			}
			outputChannel.show(true);
			void vscode.window.showErrorMessage(
				installed ? `pip finished, but language server setup failed. ${toErrorMessage(error)}`
					: `Failed to install siglus-ssu. ${toErrorMessage(error)}`,
			);
		} finally {
			statusBarItem.dispose();
		}
	})().finally(() => {
		installSiglusSsuJob = undefined;
	});
	return installSiglusSsuJob;
}

function scheduleSiglusSsuInstallWithProgress(): void {
	if (installSiglusSsuJob || installSiglusSsuScheduled) {
		return;
	}
	installSiglusSsuScheduled = true;
	setTimeout(() => {
		installSiglusSsuScheduled = false;
		void installSiglusSsuWithProgress();
	}, 0);
}

async function handleLanguageServerStartError(error: unknown): Promise<void> {
	if (!isMissingCommandError(error)) {
		serverOutput?.show(true);
		void vscode.window.showErrorMessage(
			`Failed to start SiglusSS language server. Check siglusSS.siglusSsuPath. ${toErrorMessage(error)}`,
		);
		return;
	}
	const action = await vscode.window.showErrorMessage(
		'siglus-ssu is not installed or is not available from the configured path.',
		...(getConfiguredPath() === 'siglus-ssu' ? ['Install siglus-ssu'] : []),
		'Set Path',
	);
	if (action === 'Install siglus-ssu') {
		scheduleSiglusSsuInstallWithProgress();
		return;
	}
	if (action === 'Set Path') {
		await promptForSiglusSsuPath();
	}
}

function queueLanguageClientOperation<T>(operation: () => Promise<T>): Promise<T> {
	const job = languageClientOperation.then(operation);
	languageClientOperation = job.then(() => undefined, () => undefined);
	return job;
}

function restartLanguageClientProcess(beforeStart?: () => Promise<void>): Promise<boolean> {
	const generation = ++languageServerGeneration;
	return queueLanguageClientOperation(async () => {
		if (isDeactivating || generation !== languageServerGeneration) {
			return false;
		}
		try {
			const wasRunning = client?.isRunning();
			await stopLanguageClient();
			if (isDeactivating || generation !== languageServerGeneration) {
				return false;
			}
			if (beforeStart) {
				try {
					await beforeStart();
				} catch (error) {
					if (wasRunning && generation === languageServerGeneration) {
						await startLanguageClient(generation);
					}
					throw error;
				}
				if (generation !== languageServerGeneration) {
					return false;
				}
			}
			await startLanguageClient(generation);
			return generation === languageServerGeneration;
		} catch (error) {
			if (isDeactivating || generation !== languageServerGeneration) {
				return false;
			}
			if (!client?.isRunning()) {
				if (client?.state === State.StartFailed) {
					client = undefined;
				}
				languageServerState = 'error';
				updateConstProfileStatus();
				setLanguageServerStatus('$(error) SiglusSS LSP',
					`SiglusSS language server failed to start: ${toErrorMessage(error)}`, 8000);
			}
			throw error;
		}
	});
}

async function restartLanguageClient(showNotification = true): Promise<void> {
	try {
		if (await restartLanguageClientProcess() && showNotification) {
			void vscode.window.showInformationMessage('SiglusSS language server restarted.');
		}
	} catch (error) {
		await handleLanguageServerStartError(error);
	}
}

export async function activate(context: vscode.ExtensionContext): Promise<void> {
	readFlagController = new ReadFlagController();
	context.subscriptions.push(readFlagController);
	context.subscriptions.push(getServerOutputChannel());
	context.subscriptions.push(getLanguageServerStatusItem());
	context.subscriptions.push(getConstProfileStatusItem());
	context.subscriptions.push(vscode.window.onDidChangeActiveTextEditor(syncConstProfileVisibility));
	updateConstProfileStatus();
	const openDocument = async (document: vscode.TextDocument) => {
		void ensureSiglusEncoding(document);
		if (languageServerGeneration !== 0 || !isSiglusDocument(document)) {
			return;
		}
		try {
			if (await restartLanguageClientProcess()) {
				setTimeout(() => { void checkSiglusSsuUpdateWithProgress(context); }, 5000);
			}
		} catch (error) {
			await handleLanguageServerStartError(error);
		}
	};
	context.subscriptions.push(vscode.workspace.onDidOpenTextDocument(openDocument));
	context.subscriptions.push(
		vscode.commands.registerCommand('siglusSS.restartLanguageServer', () => restartLanguageClient()),
		vscode.commands.registerCommand('siglusSS.selectConstProfile', selectConstProfile),
		vscode.commands.registerCommand('siglusSS.readFlags', () => readFlagController?.showMenu()),
		vscode.commands.registerCommand('siglusSS.refreshReadFlags', () => readFlagController?.refresh()),
		vscode.commands.registerCommand('siglusSS.goToFirstUnreadFlag', (uri?: vscode.Uri) => readFlagController?.sceneAction('first', uri)),
		vscode.commands.registerCommand('siglusSS.goToPreviousUnreadFlag', (uri?: vscode.Uri) => readFlagController?.sceneAction('previous', uri)),
		vscode.commands.registerCommand('siglusSS.goToNextUnreadFlag', (uri?: vscode.Uri) => readFlagController?.sceneAction('next', uri)),
		vscode.commands.registerCommand('siglusSS.goToLastUnreadFlag', (uri?: vscode.Uri) => readFlagController?.sceneAction('last', uri)),
		vscode.commands.registerCommand('siglusSS.markFlagRead', (uri?: vscode.Uri) => readFlagController?.sceneAction('read', uri)),
		vscode.commands.registerCommand('siglusSS.markFlagUnread', (uri?: vscode.Uri) => readFlagController?.sceneAction('unread', uri)),
	);
	context.subscriptions.push(
		vscode.workspace.onDidChangeConfiguration((event) => {
			if (
				configuringInstalledPath &&
				event.affectsConfiguration('siglusSS.siglusSsuPath')
			) {
				return;
			}
			if (
				event.affectsConfiguration('siglusSS.siglusSsuPath') ||
				event.affectsConfiguration('siglusSS.serverExtraArgs') ||
				event.affectsConfiguration('siglusSS.constProfile') ||
				event.affectsConfiguration('siglusSS.readFlagsMode') ||
				(event.affectsConfiguration('siglusSS.readSavPath') &&
					vscode.workspace.getConfiguration('siglusSS').get<boolean>('readFlagsMode') === true)
			) {
				updateConstProfileStatus();
				if (languageServerGeneration !== 0) {
					void restartLanguageClient(false);
				}
			}
		}),
	);
	await Promise.all(vscode.workspace.textDocuments.map(openDocument));
}

export async function deactivate(): Promise<void> {
	isDeactivating = true;
	clearTimeout(languageServerStatusTimer);
	languageServerGeneration += 1;
	await queueLanguageClientOperation(stopLanguageClient);
}
