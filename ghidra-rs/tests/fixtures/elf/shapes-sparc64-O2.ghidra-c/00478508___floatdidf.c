
/* WARNING: Removing unreachable block (ram,0x00478508) */
/* WARNING: Removing unreachable block (ram,0x0047854c) */
/* WARNING: Removing unreachable block (ram,0x00478590) */

ulonglong __floatdidf(ulonglong param_1)

{
  ulonglong uVar1;
  ulonglong uVar2;
  ulonglong uVar3;
  
  if (param_1 == 0) {
    fzerod();
    return 0;
  }
  uVar2 = (param_1 ^ (longlong)param_1 >> 0x3f) - ((longlong)param_1 >> 0x3f);
  uVar1 = uVar2;
  __clzdi2();
  uVar3 = uVar1 ^ 0x3f;
  if ((uint)uVar3 < 0x35) {
    uVar1 = uVar2 << (0x34U - (char)uVar3 & 0x3f) ^ 0x10000000000000;
  }
  else {
    uVar1 = 10 - uVar1 & 0x3f;
    uVar1 = (uVar2 >> (sbyte)uVar1 ^ 0x20000000000000) + 1 >> 1 &
            ~(ulonglong)
             ((byte)(&_LCPI324_0)[(param_1 & -param_1) * 0x218a392cd3d5dbf >> 0x3a] == uVar1);
  }
  return ((uVar3 & 0x7f) << 0x34) + uVar1 + 0x3ff0000000000000 | param_1 & 0x8000000000000000;
}

