# Windows Lexical Candidate Rules v2

These rules supplement candidates only. They do not directly create final
predictions. FAISS remains per-action top-5 and window top-10.

| Observable evidence | Candidate |
|---|---|
| repeated 4625 against one account | T1110.001 |
| 4625 across multiple accounts | T1110 |
| 4624 LogonType 10 | T1021.001 |
| powershell | T1059.001 |
| actual Process/CommandLine cmd.exe | T1059.003 |
| whoami | T1033 |
| ipconfig | T1016 |
| net user | T1087.001 |
| vssadmin delete shadows | T1490 |
| 1102 or wevtutil clear | T1070.001 |
| 4698 or schtasks /Create | T1053.005 |
| 4720 | T1136.001 |
| 4732 and Administrators | T1098.007 |
| regsvr32 | T1218.010 |
| rundll32 | T1218.011 |
| certutil URL transfer | T1105 |
| bitsadmin transfer | T1197 |
| 4697 service installation | T1543.003 |
| Set-MpPreference disable | T1562.001 |

When an evidence-specific child is added, redundant generic parents are removed
from the fixed-size candidate list for `T1110/T1110.001` and
`T1021/T1021.001`.
