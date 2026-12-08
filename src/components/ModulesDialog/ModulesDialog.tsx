import React from "react";
import { saveAs } from "file-saver";
import {
  Alert,
  Button,
  Code,
  Group,
  Loader,
  Modal,
  ScrollArea,
  Select,
  Stack,
  Table,
  Text,
  TextInput,
} from "@mantine/core";
import { IconDownload } from "@tabler/icons-react";
import type { BiosState } from "../BiosUpload/BiosUpload";
import { modulesCsv, type ModuleEntry } from "../../lib/modules";

interface ModulesDialogProps {
  opened: boolean;
  onClose: () => void;
  bios: BiosState;
}

function errorText(e: unknown) {
  return e instanceof Error ? e.message : String(e);
}

function formatSize(size: number) {
  return size >= 1048576
    ? `${(size / 1048576).toFixed(2)} MB`
    : size >= 1024
      ? `${(size / 1024).toFixed(1)} KB`
      : `${String(size)} B`;
}

export default function ModulesDialog({
  opened,
  onClose,
  bios,
}: ModulesDialogProps) {
  const { client, info } = bios;
  const [modules, setModules] = React.useState<ModuleEntry[] | null>(null);
  const [error, setError] = React.useState<string | null>(null);
  const [busy, setBusy] = React.useState(false);
  const [filter, setFilter] = React.useState("");
  const [typeFilter, setTypeFilter] = React.useState<string | null>(null);

  React.useEffect(() => {
    setModules(null);
  }, [client]);

  React.useEffect(() => {
    if (!opened || modules) {
      return;
    }

    setError(null);
    setBusy(true);
    void (async () => {
      try {
        setModules(await client.listModules());
      } catch (e) {
        setError(errorText(e));
      } finally {
        setBusy(false);
      }
    })();
  }, [opened, modules, client]);

  const types = React.useMemo(
    () => [...new Set((modules ?? []).map((m) => m.type))].sort(),
    [modules],
  );

  const shown = React.useMemo(() => {
    const needle = filter.trim().toLowerCase();

    return (modules ?? []).filter(
      (m) =>
        (!typeFilter || m.type === typeFilter) &&
        (!needle ||
          m.name.toLowerCase().includes(needle) ||
          m.guid.includes(needle)),
    );
  }, [modules, filter, typeFilter]);

  async function save(m: ModuleEntry, what: "data" | "ffs") {
    setError(null);

    try {
      const result = await client.exportModule(m.index, what);
      saveAs(
        new Blob([result.data], { type: "application/octet-stream" }),
        result.fileName,
      );
    } catch (e) {
      setError(errorText(e));
    }
  }

  return (
    <Modal
      opened={opened}
      onClose={onClose}
      size="90%"
      title={`Firmware modules in ${info.fileName}`}
    >
      <Stack gap="sm">
        <Group gap="xs" align="flex-end">
          <TextInput
            size="xs"
            label="Filter by name or GUID"
            value={filter}
            onChange={(e) => {
              setFilter(e.target.value);
            }}
          />
          <Select
            size="xs"
            label="Type"
            clearable
            data={types}
            value={typeFilter}
            onChange={setTypeFilter}
          />
          <Button
            size="xs"
            variant="default"
            leftSection={<IconDownload size={14} />}
            disabled={!modules}
            onClick={() => {
              if (modules) {
                saveAs(
                  new Blob([modulesCsv(modules)], { type: "text/csv" }),
                  `${info.fileName.replace(/\.[^.]+$/, "")}_modules.csv`,
                );
              }
            }}
          >
            Export list (CSV)
          </Button>
          {modules && (
            <Text size="xs" c="dimmed">
              {shown.length} of {modules.length} modules
            </Text>
          )}
        </Group>

        {busy && (
          <Group gap="xs">
            <Loader size="xs" />
            <Text size="sm">Reading firmware volumes</Text>
          </Group>
        )}

        {error && (
          <Alert color="red" title="Problem">
            {error}
          </Alert>
        )}

        {modules && (
          <ScrollArea h="60vh">
            <Table stickyHeader striped verticalSpacing={2} fz="xs">
              <Table.Thead>
                <Table.Tr>
                  <Table.Th>Name</Table.Th>
                  <Table.Th>GUID</Table.Th>
                  <Table.Th>Type</Table.Th>
                  <Table.Th>Size</Table.Th>
                  <Table.Th>Sections</Table.Th>
                  <Table.Th>Export</Table.Th>
                </Table.Tr>
              </Table.Thead>
              <Table.Tbody>
                {shown.map((m) => (
                  <Table.Tr key={m.index}>
                    <Table.Td>
                      <span style={{ paddingLeft: m.depth * 12 }}>
                        {m.name || "(no name)"}
                      </span>
                    </Table.Td>
                    <Table.Td>
                      <Code fz="xs">{m.guid}</Code>
                    </Table.Td>
                    <Table.Td>{m.type}</Table.Td>
                    <Table.Td>{formatSize(m.size)}</Table.Td>
                    <Table.Td>{m.sections}</Table.Td>
                    <Table.Td>
                      <Group gap={4} wrap="nowrap">
                        <Button
                          size="compact-xs"
                          variant="default"
                          disabled={!m.dataKind}
                          onClick={() => {
                            void save(m, "data");
                          }}
                        >
                          .{m.dataKind || "-"}
                        </Button>
                        <Button
                          size="compact-xs"
                          variant="default"
                          onClick={() => {
                            void save(m, "ffs");
                          }}
                        >
                          .ffs
                        </Button>
                      </Group>
                    </Table.Td>
                  </Table.Tr>
                ))}
              </Table.Tbody>
            </Table>
          </ScrollArea>
        )}

        <Text size="xs" c="dimmed">
          The first export button saves the module's main data (for example the
          .efi image), the .ffs button saves the complete firmware file with its
          header. Modules inside compressed volumes are indented.
        </Text>
      </Stack>
    </Modal>
  );
}
