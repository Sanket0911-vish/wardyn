export default function Loading() {
  return (
    <div
      style={{
        background: "var(--bg-body)",
        minHeight: "100dvh",
        display: "flex",
        alignItems: "center",
        justifyContent: "center",
      }}
    >
      <div style={{ textAlign: "center" }}>
        <div
          style={{
            width: 40,
            height: 40,
            borderWidth: "3px",
            borderStyle: "solid",
            borderColor: "var(--primary-border)",
            borderTopColor: "var(--primary)",
            borderRadius: "50%",
            margin: "0 auto 16px",
            animation: "spin 0.8s linear infinite",
          }}
        />
        <style>{`@keyframes spin { to { transform: rotate(360deg); } }`}</style>
        <p style={{ color: "var(--text-tertiary)", fontSize: 13 }}>Loading...</p>
      </div>
    </div>
  );
}
