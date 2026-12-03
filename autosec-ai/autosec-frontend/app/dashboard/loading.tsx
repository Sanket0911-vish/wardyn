export default function DashboardLoading() {
  return (
    <div className="space-y-6" aria-busy="true" aria-label="Loading dashboard view">
      <div className="space-y-3">
        <div className="skeleton h-3 w-40" />
        <div className="skeleton h-8 w-72 max-w-full" />
        <div className="skeleton h-4 w-full max-w-xl" />
      </div>
      <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-4">
        {[0, 1, 2, 3].map((item) => (
          <div key={item} className="app-panel p-5">
            <div className="skeleton h-3 w-24" />
            <div className="skeleton mt-4 h-7 w-20" />
            <div className="skeleton mt-3 h-2 w-32" />
          </div>
        ))}
      </div>
      <div className="app-panel p-6">
        <div className="skeleton h-4 w-48" />
        <div className="mt-5 space-y-3">
          {[0, 1, 2, 3, 4].map((row) => (
            <div key={row} className="skeleton h-9 w-full" />
          ))}
        </div>
      </div>
    </div>
  );
}
