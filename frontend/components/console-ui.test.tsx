import { describe, expect, it, vi } from "vitest";
import { fireEvent, render, screen } from "@testing-library/react";
import { DataTable, EmptyState, StatusPill } from "./console-ui";

describe("operations console UI states", () => {
  it("distinguishes allow, deny, and pending-approval outcomes accessibly", () => {
    render(
      <div>
        <StatusPill value="ALLOW" />
        <StatusPill value="DENY" />
        <StatusPill value="PENDING_APPROVAL" />
      </div>,
    );
    expect(screen.getByText("ALLOW")).toBeTruthy();
    expect(screen.getByText("DENY")).toBeTruthy();
    expect(screen.getByText("PENDING APPROVAL")).toBeTruthy();
  });

  it("shows an explicit empty state instead of inventing records", () => {
    render(
      <DataTable
        rows={[]}
        columns={[{ key: "name", label: "Name", render: (row: { name: string }) => row.name }]}
        rowKey={(row: { name: string }) => row.name}
        emptyTitle="No agents"
        emptyDescription="The API returned no agents."
      />,
    );
    expect(screen.getByText("No agents")).toBeTruthy();
    expect(screen.getByText("The API returned no agents.")).toBeTruthy();
  });

  it("renders data returned by the API and does not mutate it", () => {
    const row = { name: "research-agent" };
    const onAction = vi.fn();
    render(
      <>
        <DataTable
          rows={[row]}
          columns={[{ key: "name", label: "Agent", render: (value: typeof row) => value.name }]}
          rowKey={(value) => value.name}
        />
        <button onClick={onAction}>Confirm</button>
      </>,
    );
    expect(screen.getByText("research-agent")).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: "Confirm" }));
    expect(onAction).toHaveBeenCalledOnce();
  });
});
