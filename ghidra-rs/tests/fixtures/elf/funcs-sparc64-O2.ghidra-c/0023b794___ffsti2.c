
/* WARNING: Removing unreachable block (ram,0x0023b794) */
/* WARNING: Removing unreachable block (ram,0x0023b88c) */
/* WARNING: Removing unreachable block (ram,0x0023b89c) */

longlong __ffsti2(ulonglong param_1,ulonglong param_2)

{
  uint uVar1;
  ulonglong uVar2;
  
  if (param_2 == 0 && param_1 == 0) {
    return 0;
  }
  uVar1 = 1;
  uVar2 = param_1;
  if (param_2 == 0) {
    uVar1 = 0x41;
    uVar2 = 0;
    param_2 = param_1;
  }
  if ((int)param_2 == 0) {
    param_2 = param_2 >> 0x20 | uVar2 << 0x20;
    uVar2 = uVar2 >> 0x20;
    uVar1 = uVar1 | 0x20;
  }
  if ((param_2 & 0xffff) == 0) {
    param_2 = param_2 >> 0x10 | uVar2 << 0x30;
    uVar2 = uVar2 >> 0x10;
    uVar1 = uVar1 | 0x10;
  }
  if ((param_2 & 0xff) == 0) {
    param_2 = param_2 >> 8 | uVar2 << 0x38;
    uVar2 = uVar2 >> 8;
    uVar1 = uVar1 | 8;
  }
  if ((param_2 & 0xf) == 0) {
    param_2 = param_2 >> 4 | uVar2 << 0x3c;
    uVar2 = uVar2 >> 4;
    uVar1 = uVar1 + 4;
  }
  if ((param_2 & 3) == 0) {
    param_2 = param_2 >> 2 | uVar2 << 0x3e;
    uVar1 = uVar1 + 2;
  }
  return (longlong)
         (int)((((int)(~param_2 & 1) + uVar1) - ((uint)(param_2 >> (sbyte)(~param_2 & 1)) & 1)) + 1)
  ;
}

