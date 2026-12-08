import React from "react";
import type { Updater } from "use-immer";
import { Alert, FileInput, Stack, Text } from "@mantine/core";
import { IconCpu, IconUpload } from "@tabler/icons-react";
import type { Files } from "../FileUploads/FileUploads";
import { BiosClient } from "../../lib/biosClient";
import type { BiosInfo } from "../../lib/session";
import { hex } from "../../lib/bytes";

export interface BiosState {
  client: BiosClient;
  info: BiosInfo;
}

interface BiosUploadProps {
  setFiles: Updater<Files>;
  setBios: (bios: BiosState) => void;
}

// raw bytes of the AMI capsule GUID; a .cap starts with a 0x1000 byte header
const CAPSULE_GUID_HEX = "8ba63c4a2377fb48803d578cc1fec44d";

function asContainer(name: string, bytes: Uint8Array) {
  return {
    file: new File([bytes], name),
    textContent: hex(bytes).toUpperCase(),
    isWrongFile: false,
  };
}

export default function BiosUpload({ setFiles, setBios }: BiosUploadProps) {
  const [error, setError] = React.useState<string | null>(null);
  const [busy, setBusy] = React.useState(false);

  return (
    <Stack gap="xs">
      <FileInput
        leftSection={<IconCpu />}
        rightSection={<IconUpload />}
        size="lg"
        placeholder="BIOS image (.bin, .rom or .cap)"
        accept=".bin,.rom,.cap"
        disabled={busy}
        onChange={(file) => {
          if (!file) {
            return;
          }

          setError(null);
          setBusy(true);

          void (async () => {
            const client = new BiosClient();

            try {
              let bytes = new Uint8Array(await file.arrayBuffer());

              if (
                bytes.length > 0x1000 &&
                hex(bytes.subarray(0, 16)) === CAPSULE_GUID_HEX
              ) {
                bytes = bytes.slice(0x1000);
              }

              const { info, ui } = await client.open(file.name, bytes);

              setBios({ client, info });
              setFiles((draft) => {
                draft.setupSctContainer = asContainer(
                  "Section_PE32_image_Setup_Setup.sct",
                  ui.setupSct,
                );
                draft.setupTxtContainer = {
                  file: new File([ui.ifrText], "Setup_ifr.txt"),
                  textContent: ui.ifrText,
                  isWrongFile: false,
                };
                draft.amitseSctContainer = asContainer(
                  "Section_PE32_image_AMITSE_AMITSE.sct",
                  ui.amitseSct,
                );
                draft.setupdataBinContainer = asContainer(
                  "AMITSESetupData_body.bin",
                  ui.setupdataBin,
                );
              });
            } catch (e) {
              client.terminate();
              setError(e instanceof Error ? e.message : String(e));
              setBusy(false);
            }
          })();
        }}
      />

      <Text size="xs" c="dimmed">
        Upload the complete BIOS. The setup modules are located automatically,
        no manual UEFITool or IFRExtractor steps are needed. A package with the
        .bin, .rom and .cap images is created from the editor footer.
      </Text>

      {error && (
        <Alert color="red" title="Could not open this BIOS">
          {error}
        </Alert>
      )}
    </Stack>
  );
}
