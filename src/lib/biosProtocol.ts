import type { ModuleEntry } from "./modules.ts";
import type { BiosInfo, BuildRequest } from "./session.ts";
import type { InputFile, ParsedSignature } from "./signature-input.ts";

export interface UiFiles {
  /** Setup PE32 section "as is" (UEFITool's .sct) */
  setupSct: Uint8Array;
  /** IFRExtractor compatible text */
  ifrText: string;
  amitseSct: Uint8Array;
  /** AMITSESetupData body without the 16 byte subtype GUID */
  setupdataBin: Uint8Array;
}

export type WorkerRequest =
  | { id: number; type: "open"; name: string; data: Uint8Array }
  | { id: number; type: "prepare"; request: BuildRequest }
  | { id: number; type: "listModules" }
  | { id: number; type: "exportModule"; index: number; what: "data" | "ffs" }
  | {
      id: number;
      type: "checkSignature";
      files: InputFile[];
    }
  | {
      id: number;
      type: "package";
      /** undefined = create the unsigned package */
      signatureFiles?: InputFile[];
      secondSignatureFiles?: InputFile[];
      /** embed even if the signature does not match hash.bin */
      allowMismatch?: boolean;
    };

export interface PackageSummary {
  zip: Uint8Array;
  fileName: string;
  entries: string[];
}

export type WorkerResponse =
  | { id: number; type: "progress"; text: string }
  | { id: number; type: "opened"; info: BiosInfo; ui: UiFiles }
  | { id: number; type: "modules"; modules: ModuleEntry[] }
  | { id: number; type: "exported"; fileName: string; data: Uint8Array }
  | {
      id: number;
      type: "prepared";
      hash: Uint8Array;
      serial: Uint8Array;
      warnings: string[];
      hasCapsuleHeader: boolean;
    }
  | {
      id: number;
      type: "checked";
      signature: Omit<ParsedSignature, "block">;
    }
  | ({ id: number; type: "packaged" } & PackageSummary)
  | { id: number; type: "error"; message: string };
