// Harmless demo rule used by the README example. It matches the literal
// marker string FEATHER-DEMO-SAMPLE and does not detect malware.
rule Feather_Demo_Marker {
  meta:
    severity = "suspicious"
    note = "matches the FEATHER-DEMO-SAMPLE marker used in docs"
  strings:
    $marker = "FEATHER-DEMO-SAMPLE" ascii
  condition:
    $marker
}
