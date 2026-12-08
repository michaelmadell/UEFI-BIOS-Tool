import React from "react";
import { saveAs } from "file-saver";
import {
  Accordion,
  ActionIcon,
  Alert,
  Badge,
  Button,
  Checkbox,
  Code,
  FileButton,
  FileInput,
  Group,
  Loader,
  Modal,
  ScrollArea,
  Stack,
  Table,
  Tabs,
  Text,
  TextInput,
} from "@mantine/core";
import {
  IconDownload,
  IconKey,
  IconPlus,
  IconSignature,
  IconTrash,
} from "@tabler/icons-react";
import type { BiosState } from "../BiosUpload/BiosUpload";
import type { PopulatedFiles } from "../FileUploads/FileUploads";
import type { Data } from "../scripts/types";
import { computeModifications, hexToBytes } from "../scripts/scripts";
import type { BuildRequest, KeyEdit } from "../../lib/session";
import {
  cloneLists,
  describeEntries,
  GUID_SHA256,
  GUID_X509,
  importSignatureData,
  listsEqual,
  type SigList,
} from "../../lib/secureboot";
import { hex } from "../../lib/bytes";
import { pemOrDer, privateKeyToPkcs8 } from "../../lib/pem";
import type { InputFile, ParsedSignature } from "../../lib/signature-input";

interface PackageDialogProps {
  opened: boolean;
  onClose: () => void;
  bios: BiosState;
  data: Data;
  files: PopulatedFiles;
}

type Stage = "configure" | "building" | "choose" | "signing" | "packaging" | "done";

async function readInput(file: File): Promise<InputFile> {
  return { name: file.name, data: new Uint8Array(await file.arrayBuffer()) };
}

function baseName(name: string) {
  return name.replace(/\.[^.]+$/, "");
}

function errorText(e: unknown) {
  return e instanceof Error ? e.message : String(e);
}

function entryCount(lists: SigList[]) {
  return lists.reduce((n, l) => n + l.entries.length, 0);
}

export default function PackageDialog({
  opened,
  onClose,
  bios,
  data,
  files,
}: PackageDialogProps) {
  const { info, client } = bios;

  const [outputName, setOutputName] = React.useState(
    `${baseName(info.fileName)}_mod`,
  );
  const [remark, setRemark] = React.useState("");
  const [flagPersist, setFlagPersist] = React.useState(true);
  const [flagTable, setFlagTable] = React.useState(false);
  const [flagReset, setFlagReset] = React.useState(false);
  const [setupVersion, setSetupVersion] = React.useState(
    info.setupVersionText ?? "",
  );
  const [smbiosVersion, setSmbiosVersion] = React.useState(
    info.smbiosVersion ?? "",
  );
  const [smbiosDate, setSmbiosDate] = React.useState(info.smbiosDate ?? "");

  const [keyLists, setKeyLists] = React.useState<SigList[][]>(() =>
    info.keys.map((k) => cloneLists(k.lists)),
  );
  const [replaceOnImport, setReplaceOnImport] = React.useState(false);
  const [signerCert, setSignerCert] = React.useState<File | null>(null);
  const [signerKey, setSignerKey] = React.useState<File | null>(null);

  const [stage, setStage] = React.useState<Stage>("configure");
  const [progress, setProgress] = React.useState("");
  const [error, setError] = React.useState<string | null>(null);
  const [warnings, setWarnings] = React.useState<string[]>([]);
  const [hash, setHash] = React.useState<Uint8Array | null>(null);
  const [serial, setSerial] = React.useState<Uint8Array | null>(null);
  const [hasCapsule, setHasCapsule] = React.useState(true);

  const [sigFiles, setSigFiles] = React.useState<File[]>([]);
  const [sig2Files, setSig2Files] = React.useState<File[]>([]);
  const [sigCheck, setSigCheck] = React.useState<Omit<ParsedSignature, "block"> | null>(null);
  const [allowMismatch, setAllowMismatch] = React.useState(false);
  const [resultName, setResultName] = React.useState("");

  const modifiedStores = info.keys.filter(
    (k) => !listsEqual(keyLists[k.index], k.lists),
  );

  const fail = (e: unknown) => {
    setError(errorText(e));
    setStage((s) => (s === "building" ? "configure" : s === "packaging" ? "signing" : s));
  };

  const startBuild = async () => {
    setError(null);
    setStage("building");
    setProgress("Preparing changes");

    try {
      const mods = computeModifications(data, files);
      const keyEdits: KeyEdit[] = modifiedStores.map((k) => ({
        index: k.index,
        lists: keyLists[k.index],
      }));
      let keySigning: BuildRequest["keySigning"] = null;

      if (keyEdits.length > 0 && signerCert && signerKey) {
        keySigning = {
          certDer: pemOrDer(new Uint8Array(await signerCert.arrayBuffer())),
          keyPkcs8: privateKeyToPkcs8(new Uint8Array(await signerKey.arrayBuffer())),
        };
      }

      const request: BuildRequest = {
        sourceName: info.fileName,
        outputName: outputName.trim() || "BIOS_mod",
        remark,
        capsuleFlags: flagPersist
          ? 0x10000 | (flagTable ? 0x20000 : 0) | (flagReset ? 0x40000 : 0)
          : 0,
        setupSct: mods.setupSct ? hexToBytes(mods.setupSct) : null,
        amitseSct: mods.amitseSct ? hexToBytes(mods.amitseSct) : null,
        setupdataBin: mods.setupdataBin ? hexToBytes(mods.setupdataBin) : null,
        changes: mods.changes,
        setupVersionText:
          info.setupVersionText !== null ? setupVersion : undefined,
        smbiosVersion: info.smbiosVersion !== null ? smbiosVersion : undefined,
        smbiosDate: info.smbiosDate !== null ? smbiosDate : undefined,
        keyEdits,
        keySigning,
      };

      const result = await client.prepare(request, setProgress);
      setHash(result.hash);
      setSerial(result.serial);
      setWarnings(result.warnings);
      setHasCapsule(result.hasCapsuleHeader);
      setStage("choose");
    } catch (e) {
      fail(e);
    }
  };

  const finish = async (signed: boolean) => {
    setError(null);
    setStage("packaging");
    setProgress("Creating package");

    try {
      const result = await client.createPackage(
        signed
          ? {
              signatureFiles: await Promise.all(sigFiles.map(readInput)),
              secondSignatureFiles: await Promise.all(sig2Files.map(readInput)),
              allowMismatch,
            }
          : {},
        setProgress,
      );
      saveAs(new Blob([result.zip], { type: "application/zip" }), result.fileName);
      setResultName(result.fileName);
      setStage("done");
    } catch (e) {
      fail(e);
    }
  };

  const check = async () => {
    setError(null);
    setSigCheck(null);

    try {
      setSigCheck(await client.checkSignature(await Promise.all(sigFiles.map(readInput))));
    } catch (e) {
      setError(errorText(e));
    }
  };

  const addKeyData = async (index: number, picked: File[]) => {
    setError(null);

    try {
      const incoming: SigList[] = [];

      for (const file of picked) {
        incoming.push(
          ...importSignatureData(new Uint8Array(await file.arrayBuffer())),
        );
      }

      setKeyLists((all) =>
        all.map((lists, i) => {
          if (i !== index) {
            return lists;
          }

          const next = replaceOnImport ? [] : cloneLists(lists);

          for (const list of incoming) {
            const existing = next.find((l) => l.type === list.type);
            const target = existing ?? { type: list.type, entries: [] };

            if (!existing) {
              next.push(target);
            }

            for (const entry of list.entries) {
              if (!target.entries.some((e) => hex(e.data) === hex(entry.data))) {
                target.entries.push({ owner: entry.owner, data: entry.data });
              }
            }
          }

          return next;
        }),
      );
    } catch (e) {
      setError(errorText(e));
    }
  };

  const removeEntry = (index: number, list: number, entry: number) => {
    setKeyLists((all) =>
      all.map((lists, i) =>
        i === index
          ? lists.map((l, li) =>
              li === list
                ? { type: l.type, entries: l.entries.filter((_, ei) => ei !== entry) }
                : l,
            )
          : lists,
      ),
    );
  };

  const busy = stage === "building" || stage === "packaging";

  return (
    <Modal
      opened={opened}
      onClose={busy ? () => undefined : onClose}
      title="Build BIOS package"
      size="xl"
      closeOnClickOutside={false}
    >
      {stage === "configure" && (
        <Tabs defaultValue="version">
          <Tabs.List>
            <Tabs.Tab value="version">Version</Tabs.Tab>
            <Tabs.Tab
              value="keys"
              rightSection={
                modifiedStores.length > 0 ? (
                  <Badge size="xs" color="yellow">
                    {modifiedStores.length}
                  </Badge>
                ) : undefined
              }
            >
              Secure Boot keys
            </Tabs.Tab>
            <Tabs.Tab value="output">Output</Tabs.Tab>
          </Tabs.List>

          <Tabs.Panel value="version" pt="md">
            <Stack gap="sm">
              <TextInput
                label="BIOS version shown on the main setup page"
                description={
                  info.setupVersionText === null
                    ? "Not found in this BIOS"
                    : `At most ${String(info.setupVersionCapacity)} characters; shorter text is padded with spaces`
                }
                disabled={info.setupVersionText === null}
                value={setupVersion}
                maxLength={info.setupVersionCapacity || undefined}
                onChange={(e) => {
                  setSetupVersion(e.target.value);
                }}
              />
              <Group grow align="flex-start">
                <TextInput
                  label="SMBIOS BIOS version"
                  description={`Original: ${info.smbiosVersion ?? "-"}`}
                  disabled={info.smbiosVersion === null}
                  value={smbiosVersion}
                  maxLength={info.smbiosVersion?.length}
                  onChange={(e) => {
                    setSmbiosVersion(e.target.value);
                  }}
                />
                <TextInput
                  label="SMBIOS release date"
                  description={`Original: ${info.smbiosDate ?? "-"}`}
                  disabled={info.smbiosDate === null}
                  value={smbiosDate}
                  maxLength={info.smbiosDate?.length}
                  onChange={(e) => {
                    setSmbiosDate(e.target.value);
                  }}
                />
              </Group>
              <Text size="xs" c="dimmed">
                The SMBIOS strings and the setup page string have a fixed amount
                of room in the firmware. Default values are edited in the
                settings pages (Optimal / Failsafe) and are written both to the
                setup data and to the NVRAM defaults ({info.defaultsCopies}{" "}
                copies found).
              </Text>
            </Stack>
          </Tabs.Panel>

          <Tabs.Panel value="keys" pt="md">
            <Stack gap="sm">
              <Group justify="space-between">
                <Checkbox
                  size="xs"
                  label="Replace the whole list when adding"
                  checked={replaceOnImport}
                  onChange={(e) => {
                    setReplaceOnImport(e.currentTarget.checked);
                  }}
                />
              </Group>

              <Accordion multiple variant="separated">
                {info.keys.map((k) => {
                  const lists = keyLists[k.index];
                  const views = describeEntries(lists);
                  const changed = !listsEqual(lists, k.lists);

                  return (
                    <Accordion.Item key={k.index} value={String(k.index)}>
                      <Accordion.Control>
                        <Group gap="xs">
                          <Text fw={600}>{k.kind}</Text>
                          <Text size="sm" c="dimmed">
                            {entryCount(lists)} entries
                          </Text>
                          {changed && (
                            <Badge size="xs" color="yellow">
                              modified
                            </Badge>
                          )}
                        </Group>
                      </Accordion.Control>
                      <Accordion.Panel>
                        <Stack gap="xs">
                          <Group gap="xs">
                            <FileButton
                              multiple
                              accept=".der,.cer,.crt,.pem,.esl,.auth,.bin"
                              onChange={(picked) => {
                                void addKeyData(k.index, picked);
                              }}
                            >
                              {(props) => (
                                <Button
                                  {...props}
                                  size="xs"
                                  variant="default"
                                  leftSection={<IconPlus size={14} />}
                                >
                                  Add certificate / .esl / .auth
                                </Button>
                              )}
                            </FileButton>
                            <Button
                              size="xs"
                              variant="default"
                              disabled={!changed}
                              onClick={() => {
                                setKeyLists((all) =>
                                  all.map((l, i) =>
                                    i === k.index ? cloneLists(k.lists) : l,
                                  ),
                                );
                              }}
                            >
                              Reset
                            </Button>
                            <Button
                              size="xs"
                              variant="default"
                              color="red"
                              onClick={() => {
                                setKeyLists((all) =>
                                  all.map((l, i) => (i === k.index ? [] : l)),
                                );
                              }}
                            >
                              Remove all
                            </Button>
                          </Group>

                          <ScrollArea h={views.length > 6 ? 260 : undefined}>
                            <Table fz="xs" withRowBorders>
                              <Table.Tbody>
                                {views.map((v) => (
                                  <Table.Tr key={`${String(v.list)}-${String(v.index)}`}>
                                    <Table.Td w={70}>
                                      {v.type === "x509"
                                        ? "X.509"
                                        : v.type === "sha256"
                                          ? "SHA-256"
                                          : "other"}
                                    </Table.Td>
                                    <Table.Td>
                                      {v.type === "x509" ? (
                                        <>
                                          {v.cert?.subject ?? "unreadable certificate"}
                                          <Text size="xs" c="dimmed">
                                            expires {v.cert?.notAfter ?? "?"}
                                          </Text>
                                        </>
                                      ) : (
                                        <Code>{v.hash ?? v.owner}</Code>
                                      )}
                                    </Table.Td>
                                    <Table.Td w={40}>
                                      <ActionIcon
                                        size="sm"
                                        variant="subtle"
                                        color="red"
                                        aria-label="Remove entry"
                                        onClick={() => {
                                          removeEntry(k.index, v.list, v.index);
                                        }}
                                      >
                                        <IconTrash size={14} />
                                      </ActionIcon>
                                    </Table.Td>
                                  </Table.Tr>
                                ))}
                              </Table.Tbody>
                            </Table>
                          </ScrollArea>
                        </Stack>
                      </Accordion.Panel>
                    </Accordion.Item>
                  );
                })}
              </Accordion>

              <Stack gap="xs">
                <Text size="sm" fw={600}>
                  Re-sign modified lists (optional)
                </Text>
                <Text size="xs" c="dimmed">
                  The default key files are authenticated variables. Changing a
                  list invalidates its PKCS#7 signature. Give the certificate and
                  private key of the Platform Key to sign the modified lists, or
                  add a ready-made .auth file instead. The key is only used in
                  this browser tab.
                </Text>
                <Group grow>
                  <FileInput
                    size="xs"
                    leftSection={<IconKey size={14} />}
                    placeholder="Signer certificate (PEM/DER)"
                    value={signerCert}
                    onChange={setSignerCert}
                  />
                  <FileInput
                    size="xs"
                    leftSection={<IconKey size={14} />}
                    placeholder="Private key (PEM, no passphrase)"
                    value={signerKey}
                    onChange={setSignerKey}
                  />
                </Group>
              </Stack>

              <Text size="xs" c="dimmed">
                Entry kinds: {GUID_X509.slice(0, 8)} = X.509 certificate,{" "}
                {GUID_SHA256.slice(0, 8)} = SHA-256 hash.
              </Text>
            </Stack>
          </Tabs.Panel>

          <Tabs.Panel value="output" pt="md">
            <Stack gap="sm">
              <TextInput
                label="File name (without extension)"
                value={outputName}
                onChange={(e) => {
                  setOutputName(e.target.value.replace(/[^\p{L}\p{N} ._-]/gu, ""));
                }}
              />
              <TextInput
                label="Remark (written to History.txt)"
                value={remark}
                onChange={(e) => {
                  setRemark(e.target.value);
                }}
              />
              <Text size="sm" fw={500}>
                Capsule flags (.cap header)
              </Text>
              <Checkbox
                size="xs"
                label="CAPSULE_FLAGS_PERSIST_ACROSS_RESET (0x10000)"
                description="Needed for an update from the running OS: the firmware keeps the capsule across the reboot."
                checked={flagPersist}
                onChange={(e) => {
                  setFlagPersist(e.currentTarget.checked);
                }}
              />
              <Checkbox
                size="xs"
                label="CAPSULE_FLAGS_POPULATE_SYSTEM_TABLE (0x20000)"
                description="Publish the capsule in the EFI system table. Only valid together with persist."
                disabled={!flagPersist}
                checked={flagPersist && flagTable}
                onChange={(e) => {
                  setFlagTable(e.currentTarget.checked);
                }}
              />
              <Checkbox
                size="xs"
                label="CAPSULE_FLAGS_INITIATE_RESET (0x40000)"
                description="Ask the firmware to reset the system itself after the capsule is queued. Only valid together with persist."
                disabled={!flagPersist}
                checked={flagPersist && flagReset}
                onChange={(e) => {
                  setFlagReset(e.currentTarget.checked);
                }}
              />
              <Text size="xs" c="dimmed">
                The package contains {outputName || "BIOS_mod"}.bin (full SPI
                image), .rom (BIOS region for AFUWIN), .cap (UEFI capsule for
                external signing) and History.txt.
              </Text>
            </Stack>
          </Tabs.Panel>

          {error && (
            <Alert color="red" mt="md" title="Problem">
              {error}
            </Alert>
          )}

          <Group justify="flex-end" mt="lg">
            <Button variant="default" onClick={onClose}>
              Cancel
            </Button>
            <Button
              onClick={() => {
                void startBuild();
              }}
            >
              Build BIOS
            </Button>
          </Group>
        </Tabs>
      )}

      {busy && (
        <Group justify="center" py="xl">
          <Loader size="sm" />
          <Text>{progress}</Text>
        </Group>
      )}

      {stage === "choose" && (
        <Stack>
          <Text>
            The BIOS has been built. Do you want to sign it now?
          </Text>
          {!hasCapsule && (
            <Alert color="yellow">
              This BIOS has no capsule signature header, so it cannot be signed
              and no .cap can be created.
            </Alert>
          )}
          {warnings.map((w) => (
            <Alert key={w} color="yellow">
              {w}
            </Alert>
          ))}
          <Group justify="flex-end">
            <Button
              variant="default"
              onClick={() => {
                void finish(false);
              }}
            >
              No, create unsigned package
            </Button>
            <Button
              disabled={!hasCapsule}
              leftSection={<IconSignature size={16} />}
              onClick={() => {
                setStage("signing");
              }}
            >
              Yes, sign it
            </Button>
          </Group>
          <Text size="xs" c="dimmed">
            Unsigned packages include the serial.bin to sign, hash.bin and scripts to sign the images
            externally later.
          </Text>
        </Stack>
      )}

      {stage === "signing" && hash && serial && (
        <Stack>
          <Text size="sm">
            1. Download <Code>serial.bin</Code> (the data AMI signs) and sign
            it as a file with the RSA-2048 key (SHA-256, PKCS#1 v1.5, for
            example <Code>openssl dgst -sha256 -sign key.pem</Code>).
          </Text>
          <Group>
            <Button
              size="xs"
              variant="default"
              leftSection={<IconDownload size={14} />}
              onClick={() => {
                saveAs(
                  new Blob([serial], { type: "application/octet-stream" }),
                  "serial.bin",
                );
              }}
            >
              serial.bin
            </Button>
            <Code>SHA-256 {hex(hash)}</Code>
          </Group>
          <Text size="sm">
            2. Provide the result: the raw 256 byte signature (or a PKCS#7 without
            signed attributes), plus the signer certificate or public key
            unless that key is already in this BIOS.
          </Text>
          <FileInput
            multiple
            clearable
            placeholder="Signature (.p7, or .sig + certificate)"
            value={sigFiles}
            onChange={(picked) => {
              setSigFiles(picked);
              setSigCheck(null);
            }}
          />
          <FileInput
            multiple
            clearable
            size="xs"
            placeholder="Optional second signer (.p7, or .sig + certificate)"
            value={sig2Files}
            onChange={setSig2Files}
          />
          <Group>
            <Button
              size="xs"
              variant="default"
              disabled={sigFiles.length === 0}
              onClick={() => {
                void check();
              }}
            >
              Check signature
            </Button>
          </Group>
          {sigCheck && (
            <Alert color={sigCheck.mode ? "green" : "red"}>
              Signer: {sigCheck.signerSubject}.{" "}
              {sigCheck.mode === "digest" &&
                "The signature matches serial.bin."}
              {sigCheck.problem}
            </Alert>
          )}
          <Checkbox
            size="xs"
            label="Embed even if the signature does not match this hash"
            checked={allowMismatch}
            onChange={(e) => {
              setAllowMismatch(e.currentTarget.checked);
            }}
          />
          {error && (
            <Alert color="red" title="Problem">
              {error}
            </Alert>
          )}
          <Group justify="flex-end">
            <Button
              variant="default"
              onClick={() => {
                setStage("choose");
              }}
            >
              Back
            </Button>
            <Button
              disabled={sigFiles.length === 0}
              onClick={() => {
                void finish(true);
              }}
            >
              Embed signature and create package
            </Button>
          </Group>
        </Stack>
      )}

      {stage === "done" && (
        <Stack>
          <Alert color="green" title="Package created">
            {resultName} has been saved.
          </Alert>
          <Group justify="flex-end">
            <Button
              onClick={() => {
                setStage("configure");
                onClose();
              }}
            >
              Close
            </Button>
          </Group>
        </Stack>
      )}
    </Modal>
  );
}
