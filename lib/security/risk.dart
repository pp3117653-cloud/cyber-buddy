/// Tool risk levels (ported from Python `hitl.Risk`).
enum ToolRisk { low, med, high, critical }

extension ToolRiskValue on ToolRisk {
  /// 0..1 float used by the governance risk budget.
  double get value => index / 3.0;
  String get label => name;
}

/// Risk rating per Cyber Buddy tool.
///
/// Note: no built-in tool is rated >= 0.9 (the governance freeze
/// threshold). Human approval is the control for the high-risk tools;
/// governance freeze triggers on tripwire hits / budget exhaustion.
const Map<String, ToolRisk> toolRiskLevels = {
  'list_dir': ToolRisk.low,
  'read_file': ToolRisk.low,
  'device_info': ToolRisk.low,
  'fetch_url': ToolRisk.med,
  'write_file': ToolRisk.high,
  'delete_file': ToolRisk.high,
  'http_post': ToolRisk.high,
};

ToolRisk riskLevelForTool(String tool) =>
    toolRiskLevels[tool] ?? ToolRisk.med;

double riskForTool(String tool) => riskLevelForTool(tool).value;
