import { assemblePackage, type SignedInfo } from "./package.ts";
import { BiosImage } from "./image.ts";
import { exportModule, listModules } from "./modules.ts";
import { openBios, prepareBuild, type Prepared } from "./session.ts";
import { parseSignatureFiles } from "./signature-input.ts";
import type { WorkerRequest, WorkerResponse } from "./biosProtocol.ts";

let original: Uint8Array | null = null;
let prepared: Prepared | null = null;
let moduleImage: BiosImage | null = null;

function modulesOf(): BiosImage {
  if (!original) {
    throw new Error("No BIOS is loaded");
  }

  moduleImage ??= new BiosImage(original);
  return moduleImage;
}

const scope = self as unknown as {
  postMessage(message: unknown, transfer?: Transferable[]): void;
};

function post(message: WorkerResponse, transfer: Transferable[] = []) {
  scope.postMessage(message, transfer);
}

async function handle(msg: WorkerRequest) {
  switch (msg.type) {
    case "open": {
      original = msg.data;
      prepared = null;
      moduleImage = null;
      const { info, modules } = await openBios(msg.data, msg.name);
      post({
        id: msg.id,
        type: "opened",
        info,
        ui: {
          setupSct: modules.setup.sct,
          ifrText: modules.ifrText,
          amitseSct: modules.amitse.sct,
          setupdataBin: modules.setupdataBody.slice(),
        },
      });
      return;
    }

    case "prepare": {
      if (!original) {
        throw new Error("No BIOS is loaded");
      }

      prepared = await prepareBuild(original, msg.request, (text) => {
        post({ id: msg.id, type: "progress", text });
      });
      post({
        id: msg.id,
        type: "prepared",
        hash: prepared.hash,
        serial: prepared.serial,
        warnings: prepared.warnings,
        hasCapsuleHeader: prepared.capHeaderRomOffset >= 0,
      });
      return;
    }

    case "listModules": {
      post({ id: msg.id, type: "modules", modules: listModules(modulesOf()) });
      return;
    }

    case "exportModule": {
      const result = exportModule(modulesOf(), msg.index, msg.what);
      post({ id: msg.id, type: "exported", ...result }, [result.data.buffer]);
      return;
    }

    case "checkSignature": {
      if (!prepared) {
        throw new Error("Build the BIOS first");
      }

      const { block: _block, ...rest } = await parseSignatureFiles(
        msg.files,
        prepared.hash,
        prepared.knownModuli,
      );
      void _block;
      post({ id: msg.id, type: "checked", signature: rest });
      return;
    }

    case "package": {
      if (!prepared) {
        throw new Error("Build the BIOS first");
      }

      let signed: SignedInfo | null = null;

      if (msg.signatureFiles) {
        const first = await parseSignatureFiles(
          msg.signatureFiles,
          prepared.hash,
          prepared.knownModuli,
        );

        if (first.mode === null && !msg.allowMismatch) {
          throw new Error(first.problem ?? "Signature does not match");
        }

        const blocks = [first.block];

        if (msg.secondSignatureFiles && msg.secondSignatureFiles.length > 0) {
          const second = await parseSignatureFiles(
            msg.secondSignatureFiles,
            prepared.hash,
            prepared.knownModuli,
          );

          if (second.mode === null && !msg.allowMismatch) {
            throw new Error(`Second signature: ${second.problem ?? "does not match"}`);
          }

          blocks.push(second.block);
        }

        signed = {
          blocks,
          signerSubject: first.signerSubject,
          mode: "digest",
        };
      }

      post({ id: msg.id, type: "progress", text: "Creating package" });
      const result = assemblePackage(prepared, signed);
      post({ id: msg.id, type: "packaged", ...result }, [result.zip.buffer]);
      return;
    }
  }
}

onmessage = (e: MessageEvent<WorkerRequest>) => {
  handle(e.data).catch((error: unknown) => {
    post({
      id: e.data.id,
      type: "error",
      message: error instanceof Error ? error.message : String(error),
    });
  });
};
