
float __cdecl sqrtf(float param_1)

{
  ushort uVar1;
  uint uVar2;
  uint uVar3;
  uint uVar4;
  uint uVar5;
  
  if ((int)param_1 + 0x80800000U < 0x81000000) {
    if (param_1 == INFINITY || param_1 == 0.0) {
      return param_1;
    }
    if (0x7f800000 < (uint)param_1) {
      return (param_1 - param_1) / 0.0;
    }
    param_1 = (float)((int)(param_1 * 8388608.0) + 0xf4800000);
  }
  uVar2 = (int)param_1 << 8 | 0x80000000;
  if (((uint)param_1 & 0x800000) != 0) {
    uVar2 = ((uint)param_1 & 0xffffff) << 7;
  }
  uVar1 = *(ushort *)(&DAT_00439938 + ((uint)param_1 >> 0x10 & 0xfe));
  uVar4 = (uint)((ulonglong)uVar2 * (ulonglong)uVar1 * 0x10000 >> 0x20);
  uVar5 = 0xc0000000 - (int)((ulonglong)uVar4 * (ulonglong)uVar1 * 0x10000 >> 0x20);
  uVar4 = (int)((ulonglong)uVar4 * (ulonglong)uVar5 >> 0x20) * 2;
  uVar4 = (int)((ulonglong)uVar4 *
                (ulonglong)
                (0xc0000000 -
                (int)((ulonglong)uVar4 *
                      (ulonglong)
                      (uint)((int)((ulonglong)uVar5 * (ulonglong)uVar1 * 0x10000 >> 0x20) * 2) >>
                     0x20)) >> 0x20) - 1U >> 6;
  uVar2 = uVar4 * uVar4 + uVar2 * -0x10000 + uVar4;
  uVar5 = uVar4 + uVar2 + 1;
  if (uVar5 == 0) {
    uVar3 = 0;
  }
  else {
    uVar3 = 0x1000000;
  }
  return (float)(uVar4 - ((int)uVar2 >> 0x1f) & 0x7fffff |
                ((uint)param_1 >> 1) + 0x1fc00000 & 0x7f800000) +
         (float)((uVar5 ^ uVar2) & 0x80000000 | uVar3);
}

