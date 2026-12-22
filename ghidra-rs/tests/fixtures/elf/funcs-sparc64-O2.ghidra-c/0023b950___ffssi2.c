
/* WARNING: Removing unreachable block (ram,0x0023b950) */
/* WARNING: Removing unreachable block (ram,0x0023b9d4) */
/* WARNING: Removing unreachable block (ram,0x0023b9e4) */

longlong __ffssi2(ulonglong param_1)

{
  uint uVar1;
  
  if ((int)param_1 == 0) {
    return 0;
  }
  uVar1 = 1;
  if ((param_1 & 0xffff) == 0) {
    uVar1 = 0x11;
    param_1 = (param_1 & 0xffffffff) >> 0x10;
  }
  if ((param_1 & 0xff) == 0) {
    param_1 = (param_1 & 0xffffffff) >> 8;
    uVar1 = uVar1 | 8;
  }
  if ((param_1 & 0xf) == 0) {
    param_1 = (param_1 & 0xffffffff) >> 4;
    uVar1 = uVar1 | 4;
  }
  if ((param_1 & 3) == 0) {
    param_1 = (param_1 & 0xffffffff) >> 2;
    uVar1 = uVar1 | 2;
  }
  return (longlong)
         (int)(uVar1 - (((uint)param_1 | 0xfffffffe) +
                       ((uint)((param_1 & 0xffffffff) >> (~(byte)param_1 & 1)) & 1)));
}

