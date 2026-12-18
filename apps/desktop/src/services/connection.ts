import type {
  ConnectionStatus,
  PairedDevice,
  DiscoveredDevice,
  MirroredNotification,
  CliProcessStatus,
  FileTransferStatus,
  TransferHistoryItem,
  SokoPacketEnvelope,
  PairRequestPending,
  AudioStreamStatus,
  AiTokenSummary,
  CliAgentId,
  AgentActivityStatus,
  AgentSessionInfo,
} from '../types/index.ts';

type ConnectionEventListener = (status: ConnectionStatus, device: PairedDevice | null) => void;
type NotificationListener = (notification: MirroredNotification) => void;
type CliListener = (cli: CliProcessStatus) => void;
type TransferListener = (transfer: FileTransferStatus) => void;
type TransferHistoryListener = (history: TransferHistoryItem[]) => void;
type BridgeEventListener = (isOnline: boolean, clientCount: number, localIps: string[]) => void;
type PendingPairListener = (request: PairRequestPending) => void;
type AudioStatusListener = (status: AudioStreamStatus) => void;
type TokenStatsListener = (stats: AiTokenSummary) => void;
type AgentActivityListener = (status: AgentActivityStatus) => void;
type DiscoveredDevicesListener = (devices: DiscoveredDevice[]) => void;

export interface AgentTranscriptResponse {
  success: boolean;
  sessionId?: string;
  totalTurns?: number;
  isWorking?: boolean;
  isWaiting?: boolean;
  cursor?: number;
  turns?: any[];
  error?: string;
}

/**
 * Singleton Connection Manager for Soko Desktop.
 *
 * Coordinates live WebSocket connections to the local Soko bridge / mobile companion,
 * handles BLE and Wi-Fi state synchronization, SAS pairing code verification,
 * and distributes live packet streams to Dynamic Island HUD and Settings.
 */
class ConnectionManager {
  private static instance: ConnectionManager;
  private ws: WebSocket | null = null;
  private status: ConnectionStatus = 'disconnected';
  private activeDevice: PairedDevice | null = null;
  private discoveredDevice: DiscoveredDevice | null = null;
  private discoveredDevices: DiscoveredDevice[] = [];
  private sasPin: string = '482 195';
  private bridgeUrl: string = typeof window !== 'undefined' && window.electronAPI ? 'wss://127.0.0.1:8766' : 'ws://127.0.0.1:8766';
  private localIps: string[] = [];
  private activeClients: number = 0;
  private isBridgeConnected: boolean = false;
  private lastPingSentAt: number = 0;
  private certFingerprint: string | null = null;

  private statusListeners: Set<ConnectionEventListener> = new Set();
  private discoveredDevicesListeners: Set<DiscoveredDevicesListener> = new Set();
  private notificationListeners: Set<NotificationListener> = new Set();
  private cliListeners: Set<CliListener> = new Set();
  private transferListeners: Set<TransferListener> = new Set();
  private bridgeListeners: Set<BridgeEventListener> = new Set();
  private pendingPairListeners: Set<PendingPairListener> = new Set();
  private audioStatusListeners: Set<AudioStatusListener> = new Set();
  private gitActivityListeners: Set<(event: { action: 'commit' | 'push'; timestamp: number }) => void> = new Set();
  private tokenStatsListeners: Set<TokenStatsListener> = new Set();
  private tokenStats: AiTokenSummary | null = null;
  private agentActivityListeners: Set<AgentActivityListener> = new Set();
  private sessionStreamListeners: Map<string, Set<(delta: any) => void>> = new Map();
  private agentActivity: AgentActivityStatus = {
    agent: null,
    name: null,
    status: 'idle',
    detail: '',
    timestamp: Date.now(),
  };
  private audioStatus: AudioStreamStatus = {
    isPlaying: false,
    isStreamingToMobile: false,
    activeListeners: 0,
  };

  private reconnectTimer: any = null;
  private heartbeatTimer: any = null;

  private activeUploadXhr: XMLHttpRequest | null = null;
  private lastTransferredFile: File | null = null;
  private currentTransferStatus: FileTransferStatus | null = null;
  private transferHistoryListeners: Set<TransferHistoryListener> = new Set();
  private transferHistory: TransferHistoryItem[] = [];
  private hasAutoScanned: boolean = false;
  private activeScanPromise: Promise<DiscoveredDevice[]> | null = null;
  private isScanning: boolean = false;

  private constructor() {
    this.loadTransferHistory();
    this.initWebSocket();
  }

  public static getInstance(): ConnectionManager {
    if (!ConnectionManager.instance) {
      ConnectionManager.instance = new ConnectionManager();
    }
    return ConnectionManager.instance;
  }

  public getStatus(): ConnectionStatus {
    return this.status;
  }

  public getCurrentTransfer(): FileTransferStatus | null {
    return this.currentTransferStatus;
  }

  public getActiveDevice(): PairedDevice | null {
    return this.activeDevice;
  }

  public getDiscoveredDevice(): DiscoveredDevice | null {
    return this.discoveredDevice;
  }

  public getDiscoveredDevices(): DiscoveredDevice[] {
    return [...this.discoveredDevices];
  }

  public subscribeDiscoveredDevices(listener: DiscoveredDevicesListener): () => void {
    this.discoveredDevicesListeners.add(listener);
    listener([...this.discoveredDevices]);
    return () => this.discoveredDevicesListeners.delete(listener);
  }

  private notifyDiscoveredDevices(): void {
    const list = [...this.discoveredDevices];
    this.discoveredDevicesListeners.forEach((l) => l(list));
  }

  public getSasPin(): string {
    return this.sasPin;
  }

  public setSasPin(pin: string) {
    this.sasPin = pin;
  }

  public getLocalIps(): string[] {
    return this.localIps;
  }

  public getBridgeUrl(): string {
    return this.bridgeUrl;
  }

  public isBridgeOnline(): boolean {
    return this.isBridgeConnected;
  }

  public getCertFingerprint(): string | null {
    return this.certFingerprint;
  }

  public async getRemoteFeatures(): Promise<{
    success: boolean;
    remoteCliEnabled: boolean;
    remoteAgentDispatchEnabled: boolean;
    approvedWorkspaces: string[];
  } | null> {
    const httpUrl = this.bridgeUrl.replace(/^ws/, 'http');
    try {
      const res = await fetch(`${httpUrl}/api/security/remote-features`);
      if (res.ok) return await res.json();
    } catch (e) {
      console.warn('[ConnectionManager] Failed to load remote feature settings:', e);
    }
    return null;
  }

  public async setRemoteFeatures(update: {
    remoteCliEnabled?: boolean;
    remoteAgentDispatchEnabled?: boolean;
    approvedWorkspaces?: string[];
  }): Promise<{ success: boolean; error?: string }> {
    const httpUrl = this.bridgeUrl.replace(/^ws/, 'http');
    try {
      const res = await fetch(`${httpUrl}/api/security/remote-features`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(update),
      });
      let data: { error?: string } | null = null;
      try { data = await res.json(); } catch {}
      if (res.ok) return { success: true };
      return { success: false, error: data?.error || `HTTP ${res.status}` };
    } catch (e) {
      return { success: false, error: e instanceof Error ? e.message : String(e) };
    }
  }

  public async revokeAllSessions(): Promise<{ success: boolean; revokedCount?: number; error?: string }> {
    const httpUrl = this.bridgeUrl.replace(/^ws/, 'http');
    let confirmationId: string | undefined;
    try {
      const confRes = await fetch(`${httpUrl}/api/security/confirmations`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ action: 'auth.revoke_all' }),
      });
      if (confRes.ok) {
        const confData = await confRes.json();
        confirmationId = confData?.confirmationId;
      }
    } catch (e) {
      console.warn('[ConnectionManager] Failed to obtain revoke-all confirmation:', e);
    }
    if (!confirmationId) {
      return { success: false, error: 'Failed to obtain desktop confirmation for revoking sessions.' };
    }

    try {
      const res = await fetch(`${httpUrl}/api/auth/revoke-all`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({ confirmationId }),
      });
      let data: { revokedCount?: number; error?: string } | null = null;
      try { data = await res.json(); } catch {}
      if (res.ok) {
        this.activeDevice = null;
        this.status = 'disconnected';
        this.notifyStatus();
        return { success: true, revokedCount: data?.revokedCount };
      }
      return { success: false, error: data?.error || `HTTP ${res.status}` };
    } catch (e) {
      console.warn('[ConnectionManager] Failed to revoke all sessions via HTTP:', e);
    }

    if (this.ws && this.ws.readyState === WebSocket.OPEN) {
      this.ws.send(
        JSON.stringify({
          magic: 'SK',
          version: 1,
          packetId: Date.now(),
          timestamp: Date.now(),
          packetType: 'REVOKE_ALL_SESSIONS',
          payload: { confirmationId },
        })
      );
      this.activeDevice = null;
      this.status = 'disconnected';
      this.notifyStatus();
      return { success: true };
    }
    return { success: false };
  }

  public getActiveClients(): number {
    return this.activeClients;
  }

  public hasPerformedAutoScan(): boolean {
    return this.hasAutoScanned;
  }

  public markAutoScanPerformed(): void {
    this.hasAutoScanned = true;
  }

  public isCurrentlyScanning(): boolean {
    return this.isScanning;
  }

  public setBridgeUrl(url: string) {
    this.bridgeUrl = url;
    if (this.ws) {
      try {
        this.ws.close();
      } catch {}
    }
    this.initWebSocket();
  }

  public subscribeStatus(listener: ConnectionEventListener): () => void {
    this.statusListeners.add(listener);
    listener(this.status, this.activeDevice);
    return () => this.statusListeners.delete(listener);
  }

  public subscribeBridge(listener: BridgeEventListener): () => void {
    this.bridgeListeners.add(listener);
    listener(this.isBridgeConnected, this.activeClients, this.localIps);
    return () => this.bridgeListeners.delete(listener);
  }

  public onNotification(listener: NotificationListener): () => void {
    this.notificationListeners.add(listener);
    return () => this.notificationListeners.delete(listener);
  }

  public onCli(listener: CliListener): () => void {
    this.cliListeners.add(listener);
    return () => this.cliListeners.delete(listener);
  }

  public onTransfer(listener: TransferListener): () => void {
    this.transferListeners.add(listener);
    return () => this.transferListeners.delete(listener);
  }

  public onPendingPair(listener: PendingPairListener): () => void {
    this.pendingPairListeners.add(listener);
    return () => this.pendingPairListeners.delete(listener);
  }

  public onAudioStatus(listener: AudioStatusListener): () => void {
    this.audioStatusListeners.add(listener);
    listener(this.audioStatus);
    return () => this.audioStatusListeners.delete(listener);
  }

  public subscribeGitActivity(listener: (event: { action: 'commit' | 'push'; timestamp: number }) => void): () => void {
    this.gitActivityListeners.add(listener);
    return () => this.gitActivityListeners.delete(listener);
  }

  public getAudioStatus(): AudioStreamStatus {
    return this.audioStatus;
  }

  private updateAudioStatus(data: Partial<AudioStreamStatus>) {
    this.audioStatus = {
      playerId: data.playerId,
      playbackStatus: data.playbackStatus,
      isPlaying: data.playbackStatus ? data.playbackStatus === 'playing' : Boolean(data.isPlaying),
      canPlay: data.canPlay,
      canPause: data.canPause,
      canGoPrevious: data.canGoPrevious,
      canGoNext: data.canGoNext,
      isStreamingToMobile: Boolean(data.isStreamingToMobile),
      activeListeners: data.activeListeners || 0,
      format: data.format,
      bitrate: data.bitrate,
      source: data.source,
      isSpeakerMuted: Boolean(data.isSpeakerMuted),
      activeApp: data.activeApp,
      title: data.title,
      autoMuteSpeakerOnStream: data.autoMuteSpeakerOnStream !== false,
    };
    this.audioStatusListeners.forEach((listener) => listener(this.audioStatus));
  }

  public async fetchAudioStatus(): Promise<AudioStreamStatus> {
    const httpBase = this.bridgeUrl.replace(/^ws/, 'http');
    const before = this.audioStatus;
    try {
      const res = await fetch(`${httpBase}/api/audio/status`, { cache: 'no-store' });
      if (res.ok) {
        const data = await res.json();
        // A live event or disconnect can arrive before the startup snapshot.
        if (this.audioStatus === before) this.updateAudioStatus(data);
      }
    } catch (err) {
      console.warn('[ConnectionManager] Failed to fetch audio status:', err);
    }
    return this.audioStatus;
  }

  public async controlAudio(
    action: 'play-pause' | 'next' | 'prev' | 'play' | 'pause',
    playerId = this.audioStatus.playerId,
  ): Promise<boolean> {
    const httpBase = this.bridgeUrl.replace(/^ws/, 'http');
    try {
      const res = await fetch(`${httpBase}/api/audio/control`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ action, playerId }),
        signal: AbortSignal.timeout(5000),
      });
      return res.ok && Boolean((await res.json()).success);
    } catch (err) {
      // A lost reply does not mean the command failed to reach the player.
      // Retrying over the socket could skip twice or undo a toggle.
      console.warn('[ConnectionManager] controlAudio failed:', err);
      return false;
    }
  }

  public async setSpeakerMute(mute: boolean): Promise<boolean> {
    const httpBase = this.bridgeUrl.replace(/^ws/, 'http');
    try {
      const res = await fetch(`${httpBase}/api/audio/mute-speaker`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ mute }),
      });
      if (res.ok) {
        const data = await res.json();
        this.audioStatus = {
          ...this.audioStatus,
          isSpeakerMuted: Boolean(data.isMuted),
        };
        this.audioStatusListeners.forEach((l) => l(this.audioStatus));
        return true;
      }
    } catch (err) {
      console.warn('[ConnectionManager] setSpeakerMute failed:', err);
    }
    this.sendPacket({
      magic: 'SK',
      version: 1,
      packetId: Date.now(),
      timestamp: Date.now(),
      packetType: 'AUDIO_MUTE_SPEAKER',
      payload: { mute },
    });
    return true;
  }

  public async toggleSpeakerMute(): Promise<boolean> {
    const httpBase = this.bridgeUrl.replace(/^ws/, 'http');
    try {
      const res = await fetch(`${httpBase}/api/audio/mute-speaker`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ action: 'toggle' }),
      });
      if (res.ok) {
        const data = await res.json();
        this.audioStatus = {
          ...this.audioStatus,
          isSpeakerMuted: Boolean(data.isMuted),
        };
        this.audioStatusListeners.forEach((l) => l(this.audioStatus));
        return Boolean(data.isMuted);
      }
    } catch (err) {
      console.warn('[ConnectionManager] toggleSpeakerMute failed:', err);
    }
    const nextMute = !this.audioStatus.isSpeakerMuted;
    this.sendPacket({
      magic: 'SK',
      version: 1,
      packetId: Date.now(),
      timestamp: Date.now(),
      packetType: 'AUDIO_MUTE_SPEAKER',
      payload: { action: 'toggle' },
    });
    return nextMute;
  }

  public subscribeTokenStats(listener: TokenStatsListener): () => void {
    this.tokenStatsListeners.add(listener);
    if (this.tokenStats) {
      listener(this.tokenStats);
    } else {
      this.fetchTokenSummary();
    }
    return () => this.tokenStatsListeners.delete(listener);
  }

  public async fetchTokenSummary(): Promise<AiTokenSummary | null> {
    const httpBase = this.bridgeUrl.replace(/^ws/, 'http');
    try {
      const res = await fetch(`${httpBase}/api/tokens`);
      if (res.ok) {
        const data: AiTokenSummary = await res.json();
        this.tokenStats = data;
        this.tokenStatsListeners.forEach((l) => l(data));
        return data;
      }
    } catch (err) {
      console.warn('[ConnectionManager] Failed to fetch token summary:', err);
    }
    return this.tokenStats;
  }

  public getTokenSummary(): AiTokenSummary | null {
    return this.tokenStats;
  }

  public subscribeAgentActivity(listener: AgentActivityListener): () => void {
    this.agentActivityListeners.add(listener);
    listener(this.agentActivity);
    return () => this.agentActivityListeners.delete(listener);
  }

  public getAgentActivity(): AgentActivityStatus {
    return this.agentActivity;
  }

  public getActiveAgentSessions(): AgentSessionInfo[] {
    return this.agentActivity?.activeSessions || [];
  }

  private currentPendingPair: PairRequestPending | null = null;

  public getPendingPair(): PairRequestPending | null {
    return this.currentPendingPair;
  }

  public async fetchPendingPair(): Promise<PairRequestPending | null> {
    try {
      const httpBase = this.bridgeUrl.replace(/^ws/, 'http');
      const res = await fetch(`${httpBase}/api/devices/pending-pair`);
      if (res.ok) {
        const data = await res.json();
        if (data.pending && data.pending.length > 0) {
          this.currentPendingPair = data.pending[0];
          return this.currentPendingPair;
        } else {
          this.currentPendingPair = null;
        }
      }
    } catch {}
    return this.currentPendingPair;
  }

  public setFocusedAgentSession(sessionId: string | null): void {
    this.sendPacket({
      magic: 'SK',
      version: 1,
      packetId: Date.now(),
      timestamp: Date.now(),
      packetType: 'SET_FOCUSED_AGENT_SESSION',
      payload: { sessionId },
    });
  }

  public async fetchAgentActivity(): Promise<AgentActivityStatus> {
    const httpBase = this.bridgeUrl.replace(/^ws/, 'http');
    try {
      const res = await fetch(`${httpBase}/api/agent-activity`);
      if (res.ok) {
        const data: AgentActivityStatus = await res.json();
        this.agentActivity = data;
        this.agentActivityListeners.forEach((l) => l(data));
        return data;
      }
    } catch (err) {
      console.warn('[ConnectionManager] Failed to fetch agent activity:', err);
    }
    return this.agentActivity;
  }

  public simulateAgentActivity(agent: CliAgentId, detail?: string, durationMs?: number): void {
    this.sendPacket({
      magic: 'SK',
      version: 1,
      packetId: Date.now(),
      timestamp: Date.now(),
      packetType: 'SIMULATE_AGENT_ACTIVITY',
      payload: { agent, detail, durationMs },
    });
  }

  public async fetchDiscoveredAgentSessions(strict = false): Promise<AgentSessionInfo[]> {
    const httpBase = this.bridgeUrl.replace(/^ws/, 'http');
    try {
      const res = await fetch(`${httpBase}/api/agent/sessions`, { signal: AbortSignal.timeout(10000) });
      if (res.ok) {
        const data = await res.json();
        if (data.success && Array.isArray(data.sessions)) {
          return data.sessions;
        }
      }
      if (strict) throw new Error('Agent discovery is unavailable');
    } catch (err) {
      if (strict) throw err;
      console.warn('[ConnectionManager] Failed to fetch discovered agent sessions:', err);
    }
    return [];
  }

  public async fetchSessionTranscript(sessionId: string): Promise<AgentTranscriptResponse> {
    const httpBase = this.bridgeUrl.replace(/^ws/, 'http');
    try {
      const res = await fetch(`${httpBase}/api/agent/transcript?sessionId=${encodeURIComponent(sessionId)}`, { signal: AbortSignal.timeout(10000) });
      if (res.ok) {
        return await res.json();
      }
    } catch (err) {
      console.warn('[ConnectionManager] Failed to fetch session transcript:', err);
    }
    return { success: false, error: 'Failed to fetch transcript from bridge server.' };
  }

  public async dispatchSessionPrompt(sessionId: string, prompt: string): Promise<boolean> {
    const httpBase = this.bridgeUrl.replace(/^ws/, 'http');
    try {
      const res = await fetch(`${httpBase}/api/agent/prompt`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ sessionId, prompt }),
      });
      if (res.ok) {
        const data = await res.json();
        return data.success !== false;
      }
    } catch (err) {
      console.warn('[ConnectionManager] Failed to dispatch session prompt via HTTP:', err);
    }

    if (this.ws && this.ws.readyState === WebSocket.OPEN) {
      this.sendPacket({
        magic: 'SK',
        version: 1,
        packetId: Date.now(),
        timestamp: Date.now(),
        packetType: 'AGENT_SEND_PROMPT',
        payload: { sessionId, prompt },
      });
      return true;
    }
    return false;
  }

  public subscribeSessionStream(sessionId: string, onTurnDelta: (delta: any) => void): () => void {
    if (!this.sessionStreamListeners.has(sessionId)) {
      this.sessionStreamListeners.set(sessionId, new Set());
    }
    this.sessionStreamListeners.get(sessionId)!.add(onTurnDelta);

    this.sendPacket({
      magic: 'SK',
      version: 1,
      packetId: Date.now(),
      timestamp: Date.now(),
      packetType: 'AGENT_START_TERMINAL_STREAM',
      payload: { sessionId, stream: true },
    });

    return () => {
      const listeners = this.sessionStreamListeners.get(sessionId);
      if (listeners) {
        listeners.delete(onTurnDelta);
        if (listeners.size === 0) {
          this.sessionStreamListeners.delete(sessionId);
          this.sendPacket({
            magic: 'SK',
            version: 1,
            packetId: Date.now(),
            timestamp: Date.now(),
            packetType: 'AGENT_STOP_STREAM',
            payload: { sessionId },
          });
        }
      }
    };
  }

  public wakeToNormalMode(): void {
    if (typeof window !== 'undefined') {
      window.dispatchEvent(new CustomEvent('soko:wake-to-normal-mode'));
    }
  }

  public approvePairing(deviceId: string, approved: boolean): void {
    this.sendPacket({
      magic: 'SK',
      version: 1,
      packetId: Date.now(),
      timestamp: Date.now(),
      packetType: 'PAIR_DECISION',
      payload: { deviceId, approved },
    });
  }

  public subscribeTransferHistory(listener: TransferHistoryListener): () => void {
    this.transferHistoryListeners.add(listener);
    listener([...this.transferHistory]);
    return () => this.transferHistoryListeners.delete(listener);
  }

  public getTransferHistory(): TransferHistoryItem[] {
    return [...this.transferHistory];
  }

  public addToTransferHistory(
    item: Omit<TransferHistoryItem, 'id' | 'completedAt'> & { id?: string; completedAt?: number }
  ): void {
    const record: TransferHistoryItem = {
      id: item.id || `hist-${Date.now()}-${Math.random().toString(36).substr(2, 6)}`,
      filename: item.filename,
      totalBytes: item.totalBytes,
      completedAt: item.completedAt || Date.now(),
      direction: item.direction || 'sent',
      status: item.status || 'completed',
      sha256: item.sha256,
    };
    this.transferHistory = [record, ...this.transferHistory.filter((h) => h.id !== record.id)];
    this.saveTransferHistory();
    this.notifyTransferHistory();
  }

  private getDeletedHistoryFilenames(): Set<string> {
    try {
      const saved = localStorage.getItem('soko_deleted_history_filenames');
      if (saved) {
        return new Set(JSON.parse(saved));
      }
    } catch {}
    return new Set();
  }

  private saveDeletedHistoryFilename(filename: string): void {
    try {
      const set = this.getDeletedHistoryFilenames();
      set.add(filename);
      localStorage.setItem('soko_deleted_history_filenames', JSON.stringify([...set]));
    } catch {}
  }

  public async syncTransfersFromServer(): Promise<void> {
    try {
      const httpBase = this.bridgeUrl.replace(/^ws/, 'http');
      const res = await fetch(`${httpBase}/api/transfers`);
      if (!res.ok) return;
      const data = await res.json();
      if (data && Array.isArray(data.files)) {
        let changed = false;
        const deleted = this.getDeletedHistoryFilenames();
        for (const file of data.files) {
          if (deleted.has(file.filename)) continue;
          const exists = this.transferHistory.some((h) => h.filename === file.filename);
          if (!exists) {
            this.transferHistory.push({
              id: `srv-${file.filename}`,
              filename: file.filename,
              totalBytes: file.size,
              completedAt: file.mtime ? Math.round(file.mtime) : Date.now(),
              direction: 'received',
              status: 'completed',
            });
            changed = true;
          }
        }
        if (changed) {
          this.transferHistory.sort((a, b) => b.completedAt - a.completedAt);
          this.saveTransferHistory();
          this.notifyTransferHistory();
        }
      }
    } catch {}
  }

  /**
   * Deletes a single history record from the transfer log.
   * NOTE: Explicitly removes the history entry without deleting the physical file on disk.
   */
  public deleteTransferHistoryItem(id: string): void {
    const item = this.transferHistory.find((h) => h.id === id);
    if (item) {
      this.saveDeletedHistoryFilename(item.filename);
    }
    this.transferHistory = this.transferHistory.filter((i) => i.id !== id);
    this.saveTransferHistory();
    this.notifyTransferHistory();
  }

  /**
   * Clears the entire transfer history log.
   * NOTE: Clears the transfer log from localStorage without deleting any files on disk.
   */
  public clearTransferHistory(): void {
    for (const item of this.transferHistory) {
      this.saveDeletedHistoryFilename(item.filename);
    }
    this.transferHistory = [];
    this.saveTransferHistory();
    this.notifyTransferHistory();
  }

  public getDownloadUrl(filename: string): string {
    const httpBase = this.bridgeUrl.replace(/^ws/, 'http');
    return `${httpBase}/transfers/${encodeURIComponent(filename)}`;
  }

  public async openTransferredFile(filename: string): Promise<boolean> {
    try {
      const httpBase = this.bridgeUrl.replace(/^ws/, 'http');
      const res = await fetch(`${httpBase}/api/transfers/open`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ filename }),
      });
      if (res.ok) return true;
    } catch {}
    // Fallback: open via browser download
    window.open(this.getDownloadUrl(filename), '_blank');
    return false;
  }

  public async openTransfersFolder(): Promise<boolean> {
    try {
      const httpBase = this.bridgeUrl.replace(/^ws/, 'http');
      const res = await fetch(`${httpBase}/api/transfers/open`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ action: 'folder' }),
      });
      return res.ok;
    } catch {
      return false;
    }
  }

  public async executeCliCommand(command: string = 'sysinfo'): Promise<void> {
    const sentWs = this.sendPacket({
      magic: 'SK',
      version: 1,
      packetId: Date.now(),
      timestamp: Date.now(),
      packetType: 'CLI_EXECUTE',
      payload: {
        commandId: `cmd-${command}`,
        command,
        status: 'running',
        startedAt: Date.now(),
      },
    });

    if (!sentWs) {
      try {
        const httpBase = this.bridgeUrl.replace(/^ws/, 'http');
        await fetch(`${httpBase}/api/cli`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ command }),
        });
      } catch (err) {
        console.warn('Failed to dispatch CLI command over HTTP:', err);
      }
    }
  }

  private loadTransferHistory(): void {
    try {
      const saved = localStorage.getItem('soko_transfer_history');
      if (saved) {
        const parsed = JSON.parse(saved);
        if (Array.isArray(parsed)) this.transferHistory = parsed;
      }
    } catch {}

    this.syncTransfersFromServer();
  }

  private saveTransferHistory(): void {
    try {
      localStorage.setItem('soko_transfer_history', JSON.stringify(this.transferHistory));
    } catch {}
  }

  private notifyTransferHistory(): void {
    const list = [...this.transferHistory];
    this.transferHistoryListeners.forEach((l) => l(list));
  }

  private notifyStatus() {
    this.statusListeners.forEach((l) => l(this.status, this.activeDevice));
  }

  private notifyBridge() {
    this.bridgeListeners.forEach((l) => l(this.isBridgeConnected, this.activeClients, this.localIps));
  }

  /**
   * Initializes WebSocket client connecting to Soko Local Bridge Server.
   */
  private initWebSocket() {
    try {
      this.ws = new WebSocket(this.bridgeUrl);

      this.ws.onopen = () => {
        this.isBridgeConnected = true;
        this.notifyStatus();
        this.notifyBridge();
        this.startHeartbeat();
        this.syncTransfersFromServer();
        this.fetchTokenSummary();
        this.fetchAgentActivity();
        this.fetchAudioStatus();
        this.scanForDevices().catch(() => {});
      };

      this.ws.onmessage = (event) => {
        try {
          const packet: SokoPacketEnvelope = JSON.parse(event.data);
          this.handleInboundPacket(packet);
        } catch (e) {
          console.error('[Soko Connection] Malformed packet:', e);
        }
      };

      this.ws.onclose = () => {
        this.isBridgeConnected = false;
        this.updateAudioStatus({});
        this.stopHeartbeat();
        this.notifyBridge();
        this.scheduleReconnect();
      };

      this.ws.onerror = () => {
        this.isBridgeConnected = false;
        this.notifyBridge();
        if (typeof window === 'undefined' || !window.electronAPI) {
          if (this.bridgeUrl.includes(':8766')) {
            this.bridgeUrl = this.bridgeUrl.replace(':8766', ':8765');
          } else if (this.bridgeUrl.includes(':8765')) {
            this.bridgeUrl = this.bridgeUrl.replace(':8765', ':8766');
          }
        }
        this.ws?.close();
      };
    } catch {
      this.isBridgeConnected = false;
      this.notifyBridge();
      this.scheduleReconnect();
    }
  }

  private scheduleReconnect() {
    if (this.reconnectTimer) return;
    this.reconnectTimer = setTimeout(() => {
      this.reconnectTimer = null;
      this.initWebSocket();
    }, 5000);
  }

  private startHeartbeat() {
    this.stopHeartbeat();
    this.heartbeatTimer = setInterval(() => {
      if (this.ws && this.ws.readyState === WebSocket.OPEN) {
        this.lastPingSentAt = Date.now();
        this.ws.send(
          JSON.stringify({
            magic: 'SK',
            version: 1,
            packetId: Date.now(),
            timestamp: this.lastPingSentAt,
            packetType: 'HEARTBEAT_PING',
            payload: {},
          })
        );
      }
    }, 10000);
  }

  private stopHeartbeat() {
    if (this.heartbeatTimer) {
      clearInterval(this.heartbeatTimer);
      this.heartbeatTimer = null;
    }
  }

  private handleInboundPacket(packet: SokoPacketEnvelope) {
    if (!packet || packet.magic !== 'SK') {
      console.warn('[Security] Discarded packet with invalid framing magic bytes:', packet?.magic);
      return;
    }

    switch (packet.packetType as string) {
      case 'NETWORK_INTERFACES':
        if (Array.isArray(packet.payload?.localIps)) {
          this.localIps = packet.payload.localIps;
          this.notifyBridge();
        }
        break;
      case 'BRIDGE_STATUS':
        if (packet.payload) {
          if (packet.payload.certFingerprint) {
            this.certFingerprint = packet.payload.certFingerprint;
          }
          if (Array.isArray(packet.payload.localIps)) {
            this.localIps = packet.payload.localIps;
          }
          if (packet.payload.sasPin) {
            this.sasPin = packet.payload.sasPin;
          }
          if (packet.payload.activeClients !== undefined) {
            this.activeClients = packet.payload.activeClients;
          }
          if (Array.isArray(packet.payload.discoveredDevices)) {
            this.discoveredDevices = packet.payload.discoveredDevices;
            this.discoveredDevice = packet.payload.discoveredDevices[0] || null;
          } else if (packet.payload.discoveredDevice) {
            this.discoveredDevice = packet.payload.discoveredDevice;
            this.discoveredDevices = [packet.payload.discoveredDevice];
          } else if (packet.payload.discoveredDevice === null || packet.payload.discoveredDevices === null) {
            this.discoveredDevice = null;
            this.discoveredDevices = [];
          }

          if (packet.payload.pairedDevice && packet.payload.pairedDevice.isAuthorized) {
            this.activeDevice = packet.payload.pairedDevice;
            this.status = 'connected';
          } else if (this.discoveredDevices.length > 0 || this.discoveredDevice) {
            this.activeDevice = null;
            this.status = 'discovered';
          } else {
            this.activeDevice = null;
            this.discoveredDevice = null;
            this.discoveredDevices = [];
            this.status = 'disconnected';
          }
          this.notifyDiscoveredDevices();
          this.notifyBridge();
          this.notifyStatus();
        }
        break;

      case 'DISCOVERED_DEVICE':
      case 'DISCOVERED_DEVICES':
      case 'COMPANION_DISCOVERED':
      case 'COMPANION_DISCONNECTED':
        if (packet.payload) {
          if (Array.isArray(packet.payload.devices)) {
            this.discoveredDevices = packet.payload.devices;
            this.discoveredDevice = this.discoveredDevices[0] || null;
          } else if (Array.isArray(packet.payload.discoveredDevices)) {
            this.discoveredDevices = packet.payload.discoveredDevices;
            this.discoveredDevice = this.discoveredDevices[0] || null;
          } else if (packet.payload.device) {
            const dev = packet.payload.device;
            if (
              packet.packetType === 'COMPANION_DISCONNECTED' ||
              packet.payload.action === 'remove' ||
              packet.payload.disconnected
            ) {
              this.discoveredDevices = this.discoveredDevices.filter(
                (d) => d.id !== dev.id && (!dev.ipAddress || d.ipAddress !== dev.ipAddress)
              );
              this.discoveredDevice = this.discoveredDevices[0] || null;
            } else {
              const existingIdx = this.discoveredDevices.findIndex(
                (d) => d.id === dev.id || (dev.ipAddress && d.ipAddress === dev.ipAddress)
              );
              if (existingIdx >= 0) {
                this.discoveredDevices[existingIdx] = { ...this.discoveredDevices[existingIdx], ...dev };
              } else {
                this.discoveredDevices = [dev, ...this.discoveredDevices];
              }
              this.discoveredDevice = dev;
            }
          } else if (packet.packetType === 'COMPANION_DISCONNECTED') {
            this.discoveredDevices = [];
            this.discoveredDevice = null;
          }
          if (this.status !== 'connected') {
            this.status = this.discoveredDevices.length > 0 ? 'discovered' : 'disconnected';
          }
          this.notifyDiscoveredDevices();
          this.notifyStatus();
        }
        break;

      case 'PIN_UPDATED':
        if (packet.payload?.pin) {
          this.sasPin = packet.payload.pin;
          this.notifyStatus();
        }
        break;

      case 'HEARTBEAT_PONG':
        if (this.activeDevice) {
          const latency = Math.max(1, Date.now() - (packet.payload?.timestamp || this.lastPingSentAt));
          this.activeDevice = {
            ...this.activeDevice,
            pingMs: latency,
            lastSeen: Date.now(),
          };
          this.notifyStatus();
        }
        break;

      case 'AUDIO_STATUS':
        // The bridge reconciles desktop sessions and connector metadata.
        if (packet.payload) this.updateAudioStatus(packet.payload);
        break;

      case 'GIT_ACTIVITY_EVENT':
        if (packet.payload?.action) {
          const evt = {
            action: packet.payload.action as 'commit' | 'push',
            timestamp: packet.payload.timestamp || Date.now(),
          };
          this.gitActivityListeners.forEach((l) => l(evt));
        }
        break;

      case 'TOKEN_STATS_UPDATE':
        if (packet.payload) {
          this.tokenStats = packet.payload as AiTokenSummary;
          this.tokenStatsListeners.forEach((l) => l(this.tokenStats!));
        }
        break;

      case 'AGENT_ACTIVITY_STATUS':
        if (packet.payload) {
          this.agentActivity = packet.payload as AgentActivityStatus;
          this.agentActivityListeners.forEach((l) => l(this.agentActivity));
        }
        break;

      case 'AGENT_TRANSCRIPT_CHUNK':
      case 'AGENT_TRANSCRIPT_HISTORY':
        if (packet.payload?.sessionId) {
          const sId = packet.payload.sessionId;
          const listeners = this.sessionStreamListeners.get(sId);
          if (listeners) {
            listeners.forEach((listener) => {
              try {
                listener(packet.payload);
              } catch (e) {
                console.error('[ConnectionManager] Stream listener error:', e);
              }
            });
          }
        }
        break;

      case 'PAIR_REQUEST_PENDING':
        if (packet.payload) {
          const req: PairRequestPending = {
            deviceId: packet.payload.deviceId,
            deviceName: packet.payload.deviceName,
            model: packet.payload.model,
            pin: packet.payload.pin,
            ip: packet.payload.ip,
            timestamp: Date.now(),
          };
          this.currentPendingPair = req;
          this.pendingPairListeners.forEach((l) => l(req));
        }
        break;

      case 'PAIR_CONFIRM':
        if (packet.payload) {
          if (packet.payload.certFingerprint) {
            this.certFingerprint = packet.payload.certFingerprint;
          }
          if (packet.payload.pairedDevice) {
            this.activeDevice = packet.payload.pairedDevice;
          }
          this.currentPendingPair = null;
          this.discoveredDevice = null;
          this.status = 'connected';
          this.notifyStatus();
        }
        break;

      case 'SECURITY_ALERT':
        if (packet.payload) {
          console.warn('[ConnectionManager] Security alert received:', packet.payload);
          try {
            window.dispatchEvent(new CustomEvent('soko:security-alert', { detail: packet.payload }));
          } catch {}
        }
        break;

      case 'NOTIFICATION_POST':
        if (packet.payload) {
          // Agent completions already have their own compact HUD state. The bridge
          // also broadcasts them as notifications for phones; showing that packet
          // here duplicates the update and exposes the task prompt as a banner.
          if (packet.payload.packageName === 'com.soko.agent' && packet.payload.isAgentDone) {
            break;
          }
          if (this.activeDevice) {
            this.activeDevice.lastSeen = Date.now();
          }

          const notif: MirroredNotification = {
            id: packet.payload.id || `notif-${Date.now()}`,
            appName: packet.payload.appName || packet.payload.app_name || 'Messages',
            packageName: packet.payload.packageName || packet.payload.package_name || 'com.soko.mobile',
            title: packet.payload.title || 'Mobile Notification',
            body: packet.payload.body || '',
            timestamp: packet.payload.timestamp || Date.now(),
            iconBase64: packet.payload.iconBase64 || packet.payload.icon_base64,
            hasReplyAction: packet.payload.hasReplyAction || packet.payload.has_reply_action,
            priority: packet.payload.priority,
            isImportant: Boolean(packet.payload.isImportant || packet.payload.important || packet.payload.priority === 'high' || packet.payload.priority === 'urgent'),
            isAgentDone: Boolean(packet.payload.isAgentDone),
            isTaskDone: Boolean(packet.payload.isTaskDone),
            isSubagent: Boolean(packet.payload.isSubagent),
          };
          this.notificationListeners.forEach((l) => l(notif));
        }
        break;

      case 'CLI_EXECUTE':
      case 'CLI_OUTPUT_STREAM':
      case 'CLI_TERMINATED':
        if (packet.payload) {
          const cli: CliProcessStatus = {
            commandId: packet.payload.commandId || 'remote-cli',
            title: packet.payload.title || 'Mobile Remote Command',
            status: packet.payload.status || 'running',
            startedAt: packet.payload.startedAt || Date.now(),
            lastOutputLine: packet.payload.lastOutputLine || packet.payload.line || '',
            output: packet.payload.output || packet.payload.lastOutputLine || '',
            exitCode: packet.payload.exitCode,
          };
          this.cliListeners.forEach((l) => l(cli));
        }
        break;

      case 'FILE_OFFER':
      case 'FILE_PROGRESS':
      case 'FILE_COMPLETED':
      case 'FILE_CANCEL':
      case 'FILE_FAILED':
        if (packet.payload) {
          const isCancel = packet.packetType === 'FILE_CANCEL' || packet.payload.status === 'cancelled';
          const isFailed = packet.packetType === 'FILE_FAILED' || packet.payload.status === 'failed';
          const rawTotal = packet.payload.totalBytes;
          const rawSpeed = packet.payload.speedBytesPerSec;
          const transfer: FileTransferStatus = {
            id: packet.payload.id || 'transfer-1',
            filename: packet.payload.filename || 'mobile-transfer.apk',
            bytesDownloaded: typeof packet.payload.bytesDownloaded === 'number' && Number.isFinite(packet.payload.bytesDownloaded) ? packet.payload.bytesDownloaded : 0,
            totalBytes: typeof rawTotal === 'number' && Number.isFinite(rawTotal) && rawTotal >= 0 ? rawTotal : 0,
            speedBytesPerSec: isCancel || isFailed ? 0 : (typeof rawSpeed === 'number' && Number.isFinite(rawSpeed) && rawSpeed >= 0 ? rawSpeed : 0),
            percentage: isCancel || isFailed ? 0 : (packet.payload.percentage || 0),
            status: isCancel ? 'cancelled' : isFailed ? 'failed' : (packet.payload.status || 'active'),
            error: packet.payload.error,
          };
          this.currentTransferStatus = transfer;
          this.transferListeners.forEach((l) => l(transfer));

          if (packet.packetType === 'FILE_COMPLETED' || packet.payload.status === 'completed') {
            this.addToTransferHistory({
              id: packet.payload.id,
              filename: transfer.filename,
              totalBytes: transfer.totalBytes,
              direction: 'received',
              status: 'completed',
              sha256: packet.payload.sha256,
            });
            this.syncTransfersFromServer();
          }

          if (isCancel || isFailed || packet.packetType === 'FILE_COMPLETED' || packet.payload.status === 'completed') {
            setTimeout(() => {
              if (this.currentTransferStatus?.id === transfer.id) {
                this.currentTransferStatus = null;
              }
            }, 5000);
          }
        }
        break;
    }
  }

  /**
   * Scans for available devices (Bluetooth peripherals and Wi-Fi Companion).
   * Edge-case guarded:
   * 1. Preserves active 'connected' state if already connected.
   * 2. Debounces concurrent in-flight scans by sharing the active promise.
   * 3. Sets hasAutoScanned to true.
   */
  public scanForDevices(): Promise<DiscoveredDevice[]> {
    if (this.activeScanPromise) {
      return this.activeScanPromise;
    }

    this.hasAutoScanned = true;
    this.isScanning = true;
    const wasConnected = this.status === 'connected' || this.activeDevice !== null;

    if (!wasConnected) {
      this.status = 'scanning';
      this.notifyStatus();
    }

    const runScan = async (): Promise<DiscoveredDevice[]> => {
      const httpBase = this.bridgeUrl.replace(/^ws/, 'http');
      try {
        const res = await fetch(`${httpBase}/api/devices/scan`);
        if (res.ok) {
          const data = await res.json();
          if (Array.isArray(data.devices)) {
            this.discoveredDevices = data.devices;
            this.discoveredDevice = data.devices[0] || null;
            this.notifyDiscoveredDevices();
            return data.devices;
          }
        }
      } catch (err) {
        console.warn('[ConnectionManager] Failed to scan devices via bridge:', err);
      }

      this.discoveredDevices = [];
      this.discoveredDevice = null;
      this.notifyDiscoveredDevices();
      return [];
    };

    this.activeScanPromise = runScan()
      .finally(() => {
        this.isScanning = false;
        this.activeScanPromise = null;
        if (!wasConnected && this.status === 'scanning') {
          this.status = 'disconnected';
          this.notifyStatus();
        }
      });

    return this.activeScanPromise;
  }

  /**
   * Auto-scan helper: executes a scan at most ONCE automatically across the entire app lifecycle,
   * and ONLY if no device is already connected.
   */
  public async autoScanOnce(): Promise<DiscoveredDevice[] | null> {
    if (this.hasAutoScanned || this.status === 'connected' || this.activeDevice !== null) {
      return null;
    }
    return this.scanForDevices();
  }

  /**
   * Pairs with a user-selected device after verification.
   */
  public async pairWithDevice(
    device: DiscoveredDevice,
    pin?: string
  ): Promise<{ success: boolean; error?: string; message?: string }> {
    this.status = 'connecting';
    this.notifyStatus();

    const httpBase = this.bridgeUrl.replace(/^ws/, 'http');
    try {
      const res = await fetch(`${httpBase}/api/devices/pair-select`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          deviceId: device.id,
          name: device.name,
          model: device.model,
          transport: device.transport,
          rssi: device.rssi,
          ipAddress: device.ipAddress,
          pin: pin || this.sasPin,
        }),
      });

      const data = await res.json().catch(() => ({}));

      if (res.ok && data.success && data.pairedDevice) {
        this.activeDevice = data.pairedDevice;
        this.status = 'connected';
        this.currentPendingPair = null;
        this.notifyStatus();
        return { success: true };
      }

      const errorMsg =
        data.message ||
        data.error ||
        'Verification required: Mobile companion has not entered the 6-digit PIN yet.';
      this.status = 'discovered';
      this.notifyStatus();
      return {
        success: false,
        error: data.error || 'PIN_NOT_VERIFIED',
        message: errorMsg,
      };
    } catch (err: any) {
      console.error('[ConnectionManager] pairWithDevice failed:', err);
      this.status = 'discovered';
      this.notifyStatus();
      return {
        success: false,
        error: 'NETWORK_ERROR',
        message: `Failed to connect to bridge daemon: ${err?.message || 'Network error'}`,
      };
    }
  }

  /**
   * Scans for available devices without auto-pairing.
   */
  public async scanAndConnect(): Promise<DiscoveredDevice[]> {
    return await this.scanForDevices();
  }

  /**
   * Disconnects mobile link and completely forgets device credentials.
   */
  public disconnectDevice(): void {
    const devId = this.activeDevice?.id;
    this.status = 'disconnected';
    this.activeDevice = null;
    this.discoveredDevice = null;
    this.notifyStatus();

    this.sendPacket({
      magic: 'SK',
      version: 1,
      packetId: Date.now(),
      timestamp: Date.now(),
      packetType: 'UNPAIR_REQUEST',
      payload: { deviceId: devId, forget: true, reason: 'desktop_disconnect' },
    });

    try {
      const httpBase = this.bridgeUrl.replace(/^ws/, 'http');
      fetch(`${httpBase}/api/devices/unpair`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ deviceId: devId, forget: true }),
      }).catch(() => {});
    } catch {}
  }

  /**
   * Verifies SAS confirmation PIN.
   */
  public confirmPairing(pin: string): boolean {
    const cleanCurrent = this.sasPin.replace(/\s+/g, '');
    const cleanInput = pin.replace(/\s+/g, '');
    const isMatch = cleanCurrent === cleanInput;
    if (isMatch && this.status !== 'connected' && this.activeDevice) {
      this.status = 'connected';
      this.notifyStatus();
    }
    return isMatch;
  }

  /**
   * Regenerates a fresh 6-digit SAS PIN.
   */
  public regeneratePin(): string {
    const part1 = Math.floor(100 + Math.random() * 900);
    const part2 = Math.floor(100 + Math.random() * 900);
    this.sasPin = `${part1} ${part2}`;
    this.sendPacket({
      magic: 'SK',
      version: 1,
      packetId: Date.now(),
      timestamp: Date.now(),
      packetType: 'REGENERATE_PIN',
      payload: { pin: this.sasPin },
    });
    return this.sasPin;
  }

  /**
   * Dispatches outgoing packet to WebSocket bridge if connected.
   */
  public sendPacket(packet: SokoPacketEnvelope | Record<string, any>): boolean {
    if (this.ws && this.ws.readyState === WebSocket.OPEN) {
      try {
        this.ws.send(JSON.stringify(packet));
        return true;
      } catch {
        return false;
      }
    }
    return false;
  }

  /**
   * Diagnostic test triggers
   */
  public sendTestNotification(appName = 'WhatsApp', title = 'Alex Rivera', body = 'Testing live Dynamic Island notification mirroring!') {
    const notif: MirroredNotification = {
      id: `test-${Date.now()}`,
      appName,
      packageName: `com.${appName.toLowerCase()}.app`,
      title,
      body,
      timestamp: Date.now(),
    };
    this.notificationListeners.forEach((l) => l(notif));
  }

  public sendTestCli(cmd = 'status') {
    this.cliListeners.forEach((l) =>
      l({
        commandId: `agy-${cmd}`,
        title: `Antigravity CLI (${cmd})`,
        status: 'running',
        startedAt: Date.now(),
        lastOutputLine: 'Streaming live agent logs from desktop...',
      })
    );
  }

  private transferSimulationTimer: any = null;

  public cancelTransfer(id = 'transfer-1', filename?: string) {
    this.stopTransferSimulation();

    if (this.activeUploadXhr) {
      try {
        this.activeUploadXhr.abort();
      } catch {}
      this.activeUploadXhr = null;
    }

    const targetFilename = filename || this.lastTransferredFile?.name || 'soko-v1.0.0-release.apk';
    const totalBytes = this.lastTransferredFile?.size || 52000000;

    // Broadcast cancellation over WebSocket to phone and bridge
    const packet: SokoPacketEnvelope = {
      magic: 'SK',
      version: 1,
      packetId: Date.now(),
      timestamp: Date.now(),
      packetType: 'FILE_CANCEL',
      payload: {
        id,
        filename: targetFilename,
        status: 'cancelled',
        error: 'Transfer aborted by user',
      },
    };
    this.sendPacket(packet);

    // Also call REST cancel endpoint with explicit transferId to ensure backend stream cleanup
    try {
      const httpBase = this.bridgeUrl.replace(/^ws/, 'http');
      fetch(`${httpBase}/api/transfer/cancel`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ transferId: id, id }),
      }).catch(() => {});
    } catch {}

    const cancelledStatus: FileTransferStatus = {
      id,
      filename: targetFilename,
      bytesDownloaded: 0,
      totalBytes,
      speedBytesPerSec: 0,
      percentage: 0,
      status: 'cancelled',
      error: 'Transfer aborted by user',
    };
    this.currentTransferStatus = cancelledStatus;
    this.transferListeners.forEach((l) => l(cancelledStatus));
  }

  public retryTransfer(id = 'transfer-1', filename?: string) {
    this.stopTransferSimulation();

    if (this.lastTransferredFile) {
      this.sendRealFile(this.lastTransferredFile);
      return;
    }

    const targetFilename = filename || 'soko-v1.0.0-release.apk';

    // Broadcast retry event
    const packet: SokoPacketEnvelope = {
      magic: 'SK',
      version: 1,
      packetId: Date.now(),
      timestamp: Date.now(),
      packetType: 'FILE_RETRY',
      payload: {
        id,
        filename: targetFilename,
      },
    };
    this.sendPacket(packet);

    // Restart fresh transfer
    this.sendTestTransfer(targetFilename);
  }

  public stopTransferSimulation() {
    if (this.transferSimulationTimer) {
      clearInterval(this.transferSimulationTimer);
      this.transferSimulationTimer = null;
    }
  }

  public sendTestTransfer(filename = 'soko-v1.0.0-release.apk') {
    this.stopTransferSimulation();
    if (this.activeUploadXhr) {
      try {
        this.activeUploadXhr.abort();
      } catch {}
      this.activeUploadXhr = null;
    }

    let bytes = 8000000;
    const total = 52000000;

    const initial: FileTransferStatus = {
      id: 'transfer-1',
      filename,
      bytesDownloaded: bytes,
      totalBytes: total,
      speedBytesPerSec: 42000000,
      percentage: Math.round((bytes / total) * 100),
      status: 'active',
    };
    this.currentTransferStatus = initial;
    this.transferListeners.forEach((l) => l(initial));

    this.transferSimulationTimer = setInterval(() => {
      bytes += 11000000;
      const isDone = bytes >= total;
      const updated: FileTransferStatus = {
        id: 'transfer-1',
        filename,
        bytesDownloaded: isDone ? total : bytes,
        totalBytes: total,
        speedBytesPerSec: isDone ? 0 : 42000000,
        percentage: isDone ? 100 : Math.round((bytes / total) * 100),
        status: isDone ? 'completed' : 'active',
      };
      this.currentTransferStatus = updated;
      this.transferListeners.forEach((l) => l(updated));

      if (isDone) {
        clearInterval(this.transferSimulationTimer);
        this.transferSimulationTimer = null;
        this.addToTransferHistory({
          filename,
          totalBytes: total,
          direction: 'sent',
          status: 'completed',
        });
      }
    }, 450);
  }

  /**
   * Transmits a real user-selected file from Desktop filesystem to the local Soko bridge
   * and companion device with live upload streaming, real progress telemetry, and auto-retry.
   */
  public sendRealFile(file: File): void {
    this.stopTransferSimulation();

    if (this.activeUploadXhr) {
      try {
        this.activeUploadXhr.abort();
      } catch {}
      this.activeUploadXhr = null;
    }

    this.lastTransferredFile = file;
    const transferId = `transfer-${Date.now()}`;
    const totalBytes = file.size;

    const initial: FileTransferStatus = {
      id: transferId,
      filename: file.name,
      bytesDownloaded: 0,
      totalBytes,
      speedBytesPerSec: 0,
      percentage: 0,
      status: 'active',
    };
    this.currentTransferStatus = initial;
    this.transferListeners.forEach((l) => l(initial));

    // Broadcast file offer to mobile peer over WebSocket
    this.sendPacket({
      magic: 'SK',
      version: 1,
      packetId: Date.now(),
      timestamp: Date.now(),
      packetType: 'FILE_OFFER',
      payload: {
        id: transferId,
        filename: file.name,
        totalBytes,
        bytesDownloaded: 0,
        speedBytesPerSec: 0,
        percentage: 0,
        status: 'active',
      },
    });

    const httpBase = this.bridgeUrl.replace(/^ws/, 'http');
    const uploadUrl = `${httpBase}/api/upload?filename=${encodeURIComponent(file.name)}`;

    const xhr = new XMLHttpRequest();
    this.activeUploadXhr = xhr;

    let lastLoaded = 0;
    let lastTime = Date.now();

    xhr.upload.onprogress = (evt) => {
      if (this.activeUploadXhr !== xhr) return;
      const now = Date.now();
      const timeDiff = Math.max(0.1, (now - lastTime) / 1000);
      const bytesDiff = Math.max(0, evt.loaded - lastLoaded);
      const speed = Math.round(bytesDiff / timeDiff);

      lastLoaded = evt.loaded;
      lastTime = now;

      const pct = evt.lengthComputable
        ? Math.min(99, Math.round((evt.loaded / evt.total) * 100))
        : Math.min(99, Math.round((evt.loaded / totalBytes) * 100));

      const updated: FileTransferStatus = {
        id: transferId,
        filename: file.name,
        bytesDownloaded: evt.loaded,
        totalBytes: evt.lengthComputable ? evt.total : totalBytes,
        speedBytesPerSec: speed >= 0 && Number.isFinite(speed) ? speed : 0,
        percentage: pct,
        status: 'active',
      };
      this.currentTransferStatus = updated;
      this.transferListeners.forEach((l) => l(updated));
    };

    xhr.onload = () => {
      if (this.activeUploadXhr !== xhr) return;
      this.activeUploadXhr = null;

      if (xhr.status >= 200 && xhr.status < 300) {
        let savedFilename = file.name;
        let serverTransferId = transferId;
        let savedSha256: string | undefined;
        try {
          const parsed = JSON.parse(xhr.responseText || '{}');
          if (typeof parsed.filename === 'string' && parsed.filename) savedFilename = parsed.filename;
          if (typeof parsed.id === 'string' && parsed.id) serverTransferId = parsed.id;
          if (typeof parsed.sha256 === 'string' && parsed.sha256) savedSha256 = parsed.sha256;
        } catch {}

        const completed: FileTransferStatus = {
          id: serverTransferId,
          filename: savedFilename,
          bytesDownloaded: totalBytes,
          totalBytes,
          speedBytesPerSec: 0,
          percentage: 100,
          status: 'completed',
        };
        this.currentTransferStatus = completed;
        this.transferListeners.forEach((l) => l(completed));

        this.addToTransferHistory({
          id: serverTransferId,
          filename: savedFilename,
          totalBytes,
          direction: 'sent',
          status: 'completed',
          sha256: savedSha256,
        });
        this.syncTransfersFromServer();
      } else {
        let errMessage = 'Upload failed';
        try {
          const res = JSON.parse(xhr.responseText);
          if (res.error) errMessage = res.error;
        } catch {}
        const failed: FileTransferStatus = {
          id: transferId,
          filename: file.name,
          bytesDownloaded: lastLoaded,
          totalBytes,
          speedBytesPerSec: 0,
          percentage: Math.round((lastLoaded / totalBytes) * 100),
          status: 'failed',
          error: errMessage,
        };
        this.currentTransferStatus = failed;
        this.transferListeners.forEach((l) => l(failed));
      }
    };

    xhr.onerror = () => {
      if (this.activeUploadXhr !== xhr) return;
      this.activeUploadXhr = null;
      const failed: FileTransferStatus = {
        id: transferId,
        filename: file.name,
        bytesDownloaded: lastLoaded,
        totalBytes,
        speedBytesPerSec: 0,
        percentage: Math.round((lastLoaded / totalBytes) * 100),
        status: 'failed',
        error: 'Network error connecting to bridge upload server',
      };
      this.currentTransferStatus = failed;
      this.transferListeners.forEach((l) => l(failed));
    };

    xhr.onabort = () => {
      if (this.activeUploadXhr === xhr) {
        this.activeUploadXhr = null;
      }
    };

    xhr.open('POST', uploadUrl, true);
    xhr.setRequestHeader('Content-Type', 'application/octet-stream');
    xhr.send(file);
  }
}

export const connectionService = ConnectionManager.getInstance();
