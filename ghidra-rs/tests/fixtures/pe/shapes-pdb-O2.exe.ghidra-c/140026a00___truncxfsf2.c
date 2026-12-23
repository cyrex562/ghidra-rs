
float __cdecl __truncxfsf2(float10 *param_1)

{
  ushort uVar1;
  ushort uVar2;
  uint uVar3;
  uint uVar4;
  uint uVar5;
  ulonglong uVar6;
  ulonglong uVar7;
  
  uVar7 = *(ulonglong *)param_1;
  uVar1 = *(ushort *)((longlong)param_1 + 8);
  uVar2 = uVar1 & 0x7fff;
  uVar6 = uVar7 & 0x7fffffffffffffff;
  if ((ushort)(uVar2 + 0xc07f) < (ushort)(uVar2 + 0xbf81)) {
    uVar3 = (uint)uVar1 * 0x800000;
    uVar4 = (uint)(uVar6 >> 0x20);
    uVar5 = uVar4 >> 8;
    if ((uVar7 & 0xffffffffff) < 0x8000000001) {
      uVar4 = uVar3 + 0x40000000 + (uVar4 >> 8);
      if ((uVar7 & 0xffffffffff) == 0x8000000000) {
        uVar4 = uVar4 + (uVar5 & 1);
      }
    }
    else {
      uVar4 = (uVar3 | uVar5) + 0x40000001;
    }
  }
  else if (uVar6 == 0 || uVar2 != 0x7fff) {
    uVar4 = 0x7f800000;
    if ((uVar2 < 0x407f) && (uVar4 = 0, 0x3f40 < uVar2)) {
      uVar7 = uVar6 >> (-(char)uVar1 & 0x3fU);
      uVar3 = (uint)(uVar7 >> 0x20);
      uVar4 = uVar3 >> 8;
      uVar7 = uVar7 & 0xffffffffff | (ulonglong)(uVar6 << (-(char)uVar1 & 0x3fU) != 0);
      if (uVar7 < 0x8000000001) {
        if (uVar7 == 0x8000000000) {
          uVar4 = (uVar3 >> 8 & 1) + (uVar3 >> 8);
        }
      }
      else {
        uVar4 = (uVar3 >> 8) + 1;
      }
    }
  }
  else {
    uVar4 = (uint)(uVar7 >> 0x28) | 0x7fc00000;
  }
  return (float)((uVar1 & 0x8000) << 0x10 | uVar4);
}

