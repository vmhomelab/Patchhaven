import { formatDate } from "../../utils/api";
import { Check } from "./ScheduleTimeFields";

const groupHex = (hex) => hex.toUpperCase().match(/../g).join(":");

// Asks the user to confirm a certificate that no authority has signed.
const CertificateNotice = ({ certificate, changed, trusted, onTrust }) => (
	<div
		role="alert"
		className="rounded-lg bg-warning-50 dark:bg-warning-900/30 border border-warning-200 dark:border-warning-600 p-3 space-y-2 text-sm text-warning-800 dark:text-warning-200"
	>
		<p>
			{changed
				? "The certificate of the server has changed."
				: "The certificate of the server is self-signed or not valid for this address."}{" "}
			Compare the SHA-256 fingerprint with the one the server shows, then
			confirm it.
		</p>
		<p className="font-mono text-xs break-all">
			{groupHex(certificate.fingerprint)}
		</p>
		<p className="text-xs break-words">
			{certificate.subject}, valid until {formatDate(certificate.not_after)}
		</p>
		<Check
			label="I trust this certificate"
			checked={trusted}
			onChange={(e) => onTrust(e.target.checked)}
		/>
	</div>
);

export default CertificateNotice;
