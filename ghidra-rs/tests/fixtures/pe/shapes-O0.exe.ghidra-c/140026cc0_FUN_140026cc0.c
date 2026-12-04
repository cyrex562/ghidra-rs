
uint FUN_140026cc0(ulonglong *param_1)

{
  ushort uVar1;
  byte bVar2;
  ushort uVar3;
  uint uVar4;
  uint uVar5;
  uint uVar6;
  ulonglong uVar7;
  ulonglong uVar8;
  
  uVar8 = *param_1;
  uVar1 = (ushort)param_1[1];
  uVar3 = uVar1 & 0x7fff;
  uVar7 = uVar8 & 0x7fffffffffffffff;
  if ((ushort)(uVar3 + 0xc07f) < (ushort)(uVar3 + 0xbf81)) {
    uVar4 = (uint)uVar1 * 0x800000;
    uVar5 = (uint)(uVar7 >> 0x20);
    uVar6 = uVar5 >> 8;
    if ((uVar8 & 0xffffffffff) < 0x8000000001) {
      uVar5 = uVar4 + 0x40000000 + (uVar5 >> 8);
      if ((uVar8 & 0xffffffffff) == 0x8000000000) {
        uVar5 = uVar5 + (uVar6 & 1);
      }
    }
    else {
      uVar5 = (uVar4 | uVar6) + 0x40000001;
    }
  }
  else if (uVar7 == 0 || uVar3 != 0x7fff) {
    uVar5 = 0x7f800000;
    if ((uVar3 < 0x407f) && (uVar5 = 0, 0x3f40 < uVar3)) {
      bVar2 = -(char)param_1[1];
      uVar8 = uVar7 >> (bVar2 & 0x3f);
      uVar4 = (uint)(uVar8 >> 0x20);
      uVar5 = uVar4 >> 8;
      uVar8 = uVar8 & 0xffffffffff | (ulonglong)(uVar7 << (bVar2 & 0x3f) != 0);
      if (uVar8 < 0x8000000001) {
        if (uVar8 == 0x8000000000) {
          uVar5 = (uVar4 >> 8 & 1) + (uVar4 >> 8);
        }
      }
      else {
        uVar5 = (uVar4 >> 8) + 1;
      }
    }
  }
  else {
    uVar5 = (uint)(uVar8 >> 0x28) | 0x7fc00000;
  }
  return (uVar1 & 0x8000) << 0x10 | uVar5;
}

