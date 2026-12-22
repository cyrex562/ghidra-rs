
/* WARNING: Removing unreachable block (ram,0x0047628c) */
/* WARNING: Removing unreachable block (ram,0x004762a8) */
/* WARNING: Removing unreachable block (ram,0x004762f0) */

longlong __floatundidf(ulonglong param_1)

{
  ulonglong uVar1;
  ulonglong uVar2;
  
  if (param_1 == 0) {
    fzerod();
    return 0;
  }
  uVar1 = param_1;
  __clzdi2();
  uVar2 = uVar1 ^ 0x3f;
  if ((uint)uVar2 < 0x35) {
    uVar1 = param_1 << (0x34U - (char)uVar2 & 0x3f) ^ 0x10000000000000;
  }
  else {
    uVar1 = 10 - uVar1 & 0x3f;
    uVar1 = (param_1 >> (sbyte)uVar1 ^ 0x20000000000000) + 1 >> 1 &
            ~(ulonglong)
             ((byte)(&_LCPI304_0)[(param_1 & -param_1) * 0x218a392cd3d5dbf >> 0x3a] == uVar1);
  }
  return ((uVar2 & 0x7f) << 0x34) + uVar1 + 0x3ff0000000000000;
}

