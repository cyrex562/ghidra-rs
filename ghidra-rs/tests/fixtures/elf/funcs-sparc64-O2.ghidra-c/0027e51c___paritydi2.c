
/* WARNING: Removing unreachable block (ram,0x0027e51c) */
/* WARNING: Removing unreachable block (ram,0x0027e558) */

uint __paritydi2(ulonglong param_1)

{
  param_1 = param_1 >> 0x20 ^ param_1;
  param_1 = param_1 >> 0x10 ^ param_1;
  param_1 = param_1 >> 8 ^ param_1;
  return 0x6996U >> (((byte)(param_1 >> 4) ^ (byte)param_1) & 0xf) & 1;
}

