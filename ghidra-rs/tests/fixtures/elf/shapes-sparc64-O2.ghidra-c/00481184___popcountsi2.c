
/* WARNING: Removing unreachable block (ram,0x00481184) */
/* WARNING: Removing unreachable block (ram,0x004811e0) */

ulonglong __popcountsi2(ulonglong param_1)

{
  ulonglong uVar1;
  
  param_1 = param_1 - ((param_1 & 0xffffffff) >> 1 & 0x55555555);
  uVar1 = (param_1 & 0x33333333) + ((param_1 & 0xffffffff) >> 2 & 0x33333333);
  return ((uVar1 + (uVar1 >> 4) & 0xf0f0f0f) * 0x1010101 & 0xffffffff) >> 0x18;
}

