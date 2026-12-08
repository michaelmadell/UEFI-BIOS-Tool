import type {
  PackageSummary,
  UiFiles,
  WorkerRequest,
  WorkerResponse,
} from "./biosProtocol.ts";
import type { ModuleEntry } from "./modules.ts";
import type { BiosInfo, BuildRequest } from "./session.ts";
import type { InputFile, ParsedSignature } from "./signature-input.ts";

type Pending = {
  resolve: (value: WorkerResponse) => void;
  reject: (error: Error) => void;
  onProgress?: (text: string) => void;
};

/** Promise based wrapper around the BIOS worker. */
export class BiosClient {
  private readonly worker: Worker;
  private nextId = 1;
  private readonly pending = new Map<number, Pending>();

  constructor() {
    this.worker = new Worker(new URL("./biosWorker.ts", import.meta.url), {
      type: "module",
    });
    this.worker.onmessage = (e: MessageEvent<WorkerResponse>) => {
      const message = e.data;
      const entry = this.pending.get(message.id);

      if (!entry) {
        return;
      }

      if (message.type === "progress") {
        entry.onProgress?.(message.text);
        return;
      }

      this.pending.delete(message.id);

      if (message.type === "error") {
        entry.reject(new Error(message.message));
      } else {
        entry.resolve(message);
      }
    };
  }

  private call(
    request: DistributiveOmit<WorkerRequest, "id">,
    onProgress?: (text: string) => void,
    transfer: Transferable[] = [],
  ): Promise<WorkerResponse> {
    const id = this.nextId++;

    return new Promise((resolve, reject) => {
      this.pending.set(id, { resolve, reject, onProgress });
      this.worker.postMessage({ ...request, id }, transfer);
    });
  }

  async open(
    name: string,
    data: Uint8Array,
  ): Promise<{ info: BiosInfo; ui: UiFiles }> {
    const response = await this.call({ type: "open", name, data }, undefined, [
      data.buffer,
    ]);

    if (response.type !== "opened") {
      throw new Error("Unexpected worker response");
    }

    return { info: response.info, ui: response.ui };
  }

  async prepare(
    request: BuildRequest,
    onProgress: (text: string) => void,
  ): Promise<{ hash: Uint8Array; serial: Uint8Array; warnings: string[]; hasCapsuleHeader: boolean }> {
    const response = await this.call({ type: "prepare", request }, onProgress);

    if (response.type !== "prepared") {
      throw new Error("Unexpected worker response");
    }

    return response;
  }

  /** All firmware files of the loaded BIOS. */
  async listModules(): Promise<ModuleEntry[]> {
    const response = await this.call({ type: "listModules" });

    if (response.type !== "modules") {
      throw new Error("Unexpected worker response");
    }

    return response.modules;
  }

  async exportModule(
    index: number,
    what: "data" | "ffs",
  ): Promise<{ fileName: string; data: Uint8Array }> {
    const response = await this.call({ type: "exportModule", index, what });

    if (response.type !== "exported") {
      throw new Error("Unexpected worker response");
    }

    return response;
  }

  async checkSignature(
    files: InputFile[],
  ): Promise<Omit<ParsedSignature, "block">> {
    const response = await this.call({ type: "checkSignature", files });

    if (response.type !== "checked") {
      throw new Error("Unexpected worker response");
    }

    return response.signature;
  }

  async createPackage(
    options: {
      signatureFiles?: InputFile[];
      secondSignatureFiles?: InputFile[];
      allowMismatch?: boolean;
    },
    onProgress: (text: string) => void,
  ): Promise<PackageSummary> {
    const response = await this.call(
      { type: "package", ...options },
      onProgress,
    );

    if (response.type !== "packaged") {
      throw new Error("Unexpected worker response");
    }

    return response;
  }

  terminate() {
    this.worker.terminate();
  }
}

type DistributiveOmit<T, K extends keyof T> = T extends unknown
  ? Omit<T, K>
  : never;
