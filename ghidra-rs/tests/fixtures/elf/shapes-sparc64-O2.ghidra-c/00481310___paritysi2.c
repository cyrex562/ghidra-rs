
/* WARNING: Removing unreachable block (ram,0x00481310) */
/* WARNING: Removing unreachable block (ram,0x00481344) */

uint __paritysi2(ulonglong param_1)

{
  param_1 = (param_1 & 0xffffffff) >> 0x10 ^ param_1;
  param_1 = (param_1 & 0xffffffff) >> 8 ^ param_1;
  return 0x6996U >> (((byte)((param_1 & 0xffffffff) >> 4) ^ (byte)param_1) & 0xf) & 1;
}

