// One instance per native unlock. The handle is opaque and contains no key material.
// Native code must check it at commit and invalidate it on lock, including backgrounding.
export interface NativeVaultWriter {
  saveNote(handle: string, payload: string): Promise<void>;
  lock(handle: string): Promise<void>;
}

let nextGeneration = 0;

export class VaultSession {
  readonly generation = ++nextGeneration;
  private active = true;
  private writing = false;
  private closing?: Promise<void>;
  private listeners = new Set<() => void>();

  constructor(
    private readonly native: NativeVaultWriter,
    private readonly handle: string,
  ) {
    if (!handle.trim()) throw new Error('Missing vault session');
  }

  isActive = () => this.active;

  subscribe = (listener: () => void) => {
    this.listeners.add(listener);
    return () => {
      this.listeners.delete(listener);
    };
  };

  async saveNote(payload: string) {
    if (!this.active || this.writing) throw new Error('Vault unavailable');
    this.writing = true;
    try {
      await this.native.saveNote(this.handle, payload);
      if (!this.active) throw new Error('Vault locked');
    } finally {
      this.writing = false;
    }
  }

  lock() {
    if (this.closing) return this.closing;
    this.active = false;
    this.closing = this.closeNative().catch(() => {
      this.closing = undefined;
      throw new Error('Native lock failed');
    });
    for (const listener of this.listeners) listener();
    return this.closing;
  }

  private async closeNative() {
    await this.native.lock(this.handle);
  }
}
