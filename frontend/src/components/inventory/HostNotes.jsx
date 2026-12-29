import { useMutation, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { useAuth } from "../../contexts/AuthContext";
import { useToast } from "../../contexts/ToastContext";
import { adminHostsAPI, formatError } from "../../utils/api";

const MAX_LENGTH = 1000;

/** The notes of a host, the same ones as in the Notes tab of its host page. */
const HostNotes = ({ host }) => {
	const { canManageHosts } = useAuth();
	const toast = useToast();
	const queryClient = useQueryClient();
	// null until the user types, so that a refresh cannot overwrite a draft.
	const [draft, setDraft] = useState(null);
	const saved = host.notes || "";
	const notes = draft ?? saved;

	const save = useMutation({
		mutationFn: (text) => adminHostsAPI.updateNotes(host.id, text),
		onSuccess: async (_, text) => {
			queryClient.invalidateQueries({ queryKey: ["host", host.id] });
			queryClient.invalidateQueries({ queryKey: ["hosts"] });
			await queryClient.invalidateQueries({
				queryKey: ["inventory", "host", host.id],
			});
			// Keeps what was typed while saving.
			setDraft((current) => (current === text ? null : current));
			toast.success("Notes saved");
		},
		onError: (error) => toast.error(formatError(error)),
	});

	if (!canManageHosts()) {
		return (
			<p className="text-sm text-secondary-900 dark:text-white whitespace-pre-wrap break-words">
				{saved || "No notes yet."}
			</p>
		);
	}

	return (
		<>
			<textarea
				value={notes}
				onChange={(e) => setDraft(e.target.value)}
				aria-label="Notes"
				placeholder="Add notes about this host, such as its purpose or owner"
				rows={4}
				maxLength={MAX_LENGTH}
				className="input"
			/>
			<div className="flex items-center justify-end gap-3 mt-2">
				<span className="text-xs text-secondary-500 dark:text-secondary-300">
					{notes.length}/{MAX_LENGTH}
				</span>
				<button
					type="button"
					onClick={() => save.mutate(notes)}
					disabled={save.isPending || notes === saved}
					className="btn-primary disabled:opacity-50"
				>
					{save.isPending ? "Saving..." : "Save"}
				</button>
			</div>
		</>
	);
};

export default HostNotes;
