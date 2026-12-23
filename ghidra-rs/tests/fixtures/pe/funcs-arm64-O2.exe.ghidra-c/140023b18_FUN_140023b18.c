
char FUN_140023b18(undefined8 param_1,undefined8 param_2)

{
  return POPCOUNT((char)param_1) + POPCOUNT((char)((ulonglong)param_1 >> 8)) +
         POPCOUNT((char)((ulonglong)param_1 >> 0x10)) + POPCOUNT((char)((ulonglong)param_1 >> 0x18))
         + POPCOUNT((char)((ulonglong)param_1 >> 0x20)) +
         POPCOUNT((char)((ulonglong)param_1 >> 0x28)) + POPCOUNT((char)((ulonglong)param_1 >> 0x30))
         + POPCOUNT((char)((ulonglong)param_1 >> 0x38)) + POPCOUNT((char)param_2) +
         POPCOUNT((char)((ulonglong)param_2 >> 8)) + POPCOUNT((char)((ulonglong)param_2 >> 0x10)) +
         POPCOUNT((char)((ulonglong)param_2 >> 0x18)) + POPCOUNT((char)((ulonglong)param_2 >> 0x20))
         + POPCOUNT((char)((ulonglong)param_2 >> 0x28)) +
         POPCOUNT((char)((ulonglong)param_2 >> 0x30)) + POPCOUNT((char)((ulonglong)param_2 >> 0x38))
  ;
}

