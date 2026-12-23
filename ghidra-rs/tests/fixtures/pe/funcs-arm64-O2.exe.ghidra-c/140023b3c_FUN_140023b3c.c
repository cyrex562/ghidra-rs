
char FUN_140023b3c(undefined8 param_1)

{
  return POPCOUNT((char)param_1) + POPCOUNT((char)((ulonglong)param_1 >> 8)) +
         POPCOUNT((char)((ulonglong)param_1 >> 0x10)) + POPCOUNT((char)((ulonglong)param_1 >> 0x18))
         + POPCOUNT((char)((ulonglong)param_1 >> 0x20)) +
         POPCOUNT((char)((ulonglong)param_1 >> 0x28)) + POPCOUNT((char)((ulonglong)param_1 >> 0x30))
         + POPCOUNT((char)((ulonglong)param_1 >> 0x38));
}

