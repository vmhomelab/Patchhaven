export const Section = ({ title, action, children }) => (
	<section aria-label={title} className="card p-4 space-y-3">
		<div className="flex flex-wrap items-center justify-between gap-3">
			<h3 className="font-medium text-secondary-900 dark:text-white">
				{title}
			</h3>
			{action}
		</div>
		{children}
	</section>
);

export const Muted = ({ children }) => (
	<p className="text-sm text-secondary-500 dark:text-secondary-400">
		{children}
	</p>
);

export const Problem = ({ children }) => (
	<p className="text-sm text-danger-600 dark:text-danger-400 break-words">
		{children}
	</p>
);

export const Table = ({ head, children }) => (
	<div className="overflow-x-auto">
		<table className="min-w-full text-sm text-secondary-900 dark:text-white">
			<thead>
				<tr className="text-left text-xs text-secondary-500 dark:text-secondary-400">
					{head.map((label) => (
						<th key={label} className="py-2 pr-4 font-medium">
							{label || <span className="sr-only">Actions</span>}
						</th>
					))}
				</tr>
			</thead>
			<tbody className="divide-y divide-secondary-200 dark:divide-secondary-600">
				{children}
			</tbody>
		</table>
	</div>
);
