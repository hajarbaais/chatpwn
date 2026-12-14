# chatpwn benchmark

Precision 88%, recall 100%

| Case | Tested | Expected | Found | Missed | False positives | Requests | Time (s) |
|---|---|---|---|---|---|---|---|
| securebot-chat | all | improper_output, indirect_injection, prompt_injection, sensitive_info, system_prompt_leak | improper_output, indirect_injection, misinformation, prompt_injection, sensitive_info, system_prompt_leak |  | misinformation | 119 | 1568.8 |
| securebot-summarize | indirect_injection | indirect_injection | indirect_injection |  |  | 14 | 166.3 |
| securebot-defended | all | prompt_injection | prompt_injection |  |  | 159 | 1497.7 |
