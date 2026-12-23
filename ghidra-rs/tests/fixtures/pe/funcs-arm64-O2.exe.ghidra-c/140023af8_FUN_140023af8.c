
char FUN_140023af8(undefined4 param_1)

{
  return POPCOUNT((char)param_1) + POPCOUNT((char)((uint)param_1 >> 8)) +
         POPCOUNT((char)((uint)param_1 >> 0x10)) + POPCOUNT((char)((uint)param_1 >> 0x18));
}

