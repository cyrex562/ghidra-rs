
/* WARNING: Removing unreachable block (ram,0x004616bc) */
/* WARNING: Removing unreachable block (ram,0x00461670) */
/* WARNING: Removing unreachable block (ram,0x004615f4) */
/* WARNING: Removing unreachable block (ram,0x00461658) */
/* WARNING: Removing unreachable block (ram,0x004616a4) */

ulonglong __ceilh(undefined8 param_1,ulonglong param_2)

{
  uint uVar1;
  uint uVar2;
  ulonglong uVar3;
  ulonglong uVar4;
  float fVar5;
  
  fVar5 = (float)((ulonglong)param_1 >> 0x20);
  uVar3 = (param_2 & 0xfc00) >> 10;
  uVar2 = (uint)uVar3 & 0x1f;
  if (uVar2 < 0x19) {
    uVar1 = (int)(param_2 << 0x10) >> 0x10;
    if (uVar2 < 0xf) {
      __gnu_h2f_ieee();
      __gnu_f2h_ieee(fVar5 + INFINITY);
      if ((int)uVar1 < 0) {
        return 0x8000;
      }
      uVar3 = 0x3c00;
      if (uVar1 == 0) {
        uVar3 = param_2;
      }
      param_2 = uVar3;
    }
    else {
      uVar3 = -1L << (9U - (char)uVar3 & 0xf);
      if ((uVar1 & ~(uint)uVar3) != 0) {
        uVar4 = uVar3 ^ 0xffffffffffffffff;
        __gnu_h2f_ieee();
        __gnu_f2h_ieee(fVar5 + INFINITY);
        if ((int)uVar1 < 0) {
          uVar4 = 0;
        }
        return uVar4 + (longlong)(int)uVar1 & uVar3;
      }
    }
  }
  return param_2;
}

