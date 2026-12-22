
/* WARNING: Removing unreachable block (ram,0x00273a08) */
/* WARNING: Removing unreachable block (ram,0x00273a24) */
/* WARNING: Removing unreachable block (ram,0x00273a5c) */

longlong __floatundisf(ulonglong param_1)

{
  ulonglong uVar1;
  ulonglong uVar2;
  
  if (param_1 == 0) {
    fzeros();
    return 0;
  }
  uVar1 = param_1;
  __clzdi2();
  uVar2 = uVar1 ^ 0x3f;
  if ((uint)uVar2 < 0x18) {
    uVar1 = param_1 << (0x17U - (char)uVar2 & 0x1f) ^ 0x800000;
  }
  else {
    uVar1 = 0x27 - uVar1 & 0x3f;
    uVar1 = ((param_1 >> (sbyte)uVar1 ^ 0x1000000) + 1 & 0xffffffff) >> 1 &
            ~(ulonglong)
             ((byte)(&_LCPI308_0)[(param_1 & -param_1) * 0x218a392cd3d5dbf >> 0x3a] == uVar1);
  }
  return (uVar2 & 0x7f) * 0x800000 + uVar1 + 0x3f800000;
}

