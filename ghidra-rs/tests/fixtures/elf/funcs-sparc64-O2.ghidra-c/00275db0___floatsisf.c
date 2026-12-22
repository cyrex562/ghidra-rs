
/* WARNING: Removing unreachable block (ram,0x00275db0) */
/* WARNING: Removing unreachable block (ram,0x00275de4) */
/* WARNING: Removing unreachable block (ram,0x00275e1c) */

ulonglong __floatsisf(ulonglong param_1)

{
  ulonglong uVar1;
  ulonglong uVar2;
  ulonglong uVar3;
  
  if ((int)param_1 == 0) {
    fzeros();
    return param_1;
  }
  uVar2 = (ulonglong)((int)param_1 >> 0x1f);
  uVar2 = (param_1 ^ uVar2) - uVar2;
  uVar1 = 0;
  __clzdi2();
  uVar3 = uVar1 ^ 0x1f;
  if ((uint)uVar3 < 0x18) {
    uVar1 = uVar2 << (0x17U - (char)uVar3 & 0x1f) ^ 0x800000;
  }
  else {
    uVar1 = 7 - uVar1 & 0x1f;
    uVar1 = (((uVar2 & 0xffffffff) >> (sbyte)uVar1 ^ 0x1000000) + 1 & 0xffffffff) >> 1 &
            ~(ulonglong)
             ((uint)(byte)(&_LCPI329_0)[((param_1 & -param_1) * 0x77cb531 & 0xffffffff) >> 0x1b] ==
             (uint)uVar1);
  }
  return (uVar3 & 0x3f) * 0x800000 + uVar1 + 0x3f800000 | param_1 & 0x80000000;
}

