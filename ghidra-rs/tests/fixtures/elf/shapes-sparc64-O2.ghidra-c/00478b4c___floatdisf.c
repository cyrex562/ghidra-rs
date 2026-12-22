
/* WARNING: Removing unreachable block (ram,0x00478b4c) */
/* WARNING: Removing unreachable block (ram,0x00478b80) */
/* WARNING: Removing unreachable block (ram,0x00478bb8) */

ulonglong __floatdisf(ulonglong param_1)

{
  ulonglong uVar1;
  ulonglong uVar2;
  ulonglong uVar3;
  
  if (param_1 == 0) {
    fzeros();
    return 0;
  }
  uVar2 = (param_1 ^ (longlong)param_1 >> 0x3f) - ((longlong)param_1 >> 0x3f);
  uVar1 = uVar2;
  __clzdi2();
  uVar3 = uVar1 ^ 0x3f;
  if ((uint)uVar3 < 0x18) {
    uVar1 = uVar2 << (0x17U - (char)uVar3 & 0x1f) ^ 0x800000;
  }
  else {
    uVar1 = 0x27 - uVar1 & 0x3f;
    uVar1 = ((uVar2 >> (sbyte)uVar1 ^ 0x1000000) + 1 & 0xffffffff) >> 1 &
            ~(ulonglong)
             ((byte)(&_LCPI328_0)[(param_1 & -param_1) * 0x218a392cd3d5dbf >> 0x3a] == uVar1);
  }
  return (uVar3 & 0x7f) * 0x800000 + uVar1 + 0x3f800000 | param_1 >> 0x20 & 0x80000000;
}

