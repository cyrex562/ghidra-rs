
ulonglong FUN_140026f20(ulonglong *param_1)

{
  ulonglong uVar1;
  ulonglong uVar2;
  ushort uVar3;
  uint uVar4;
  byte bVar5;
  ulonglong uVar6;
  ushort uVar7;
  ulonglong uVar8;
  ulonglong uVar9;
  ulonglong uVar10;
  ulonglong uVar11;
  ulonglong in_XMM0_Qa;
  
  uVar1 = *param_1;
  uVar2 = param_1[1];
  uVar6 = uVar2 & 0x7fffffffffffffff;
  uVar4 = (uint)(uVar6 >> 0x20);
  if (uVar6 + 0xc00f000000000000 < uVar6 + 0xbff1000000000000) {
    uVar6 = uVar2 & 0x3fffffffff;
    uVar3 = (ushort)(uVar4 >> 6);
    if (uVar6 < 0x2000000001 && (ulonglong)(uVar1 != 0) <= 0x2000000000 - uVar6) {
      uVar7 = (short)(uVar4 >> 6) + 0x4000;
      if (uVar6 == 0x2000000000 && uVar1 == 0) {
        uVar7 = uVar7 + (uVar3 & 1);
      }
    }
    else {
      uVar7 = uVar3 + 0x4001;
    }
  }
  else if (uVar6 < 0x7fff000000000001 && (ulonglong)(uVar1 != 0) <= 0x7fff000000000000 - uVar6) {
    uVar7 = 0x7c00;
    uVar4 = (uint)(ushort)(uVar6 >> 0x30);
    if (uVar4 < 0x400f) {
      uVar4 = 0x3ff1 - uVar4;
      if (uVar4 < 0x71) {
        uVar8 = uVar2 & 0xffffffffffff | 0x1000000000000;
        bVar5 = (char)(uVar6 >> 0x30) + 0xf;
        uVar10 = uVar1 << (bVar5 & 0x3f);
        uVar11 = uVar10;
        uVar6 = uVar8 << (bVar5 & 0x3f) | uVar1 >> 0x40 - (bVar5 & 0x3f);
        if ((bVar5 & 0x40) != 0) {
          uVar11 = 0;
          uVar6 = uVar10;
        }
        bVar5 = (byte)uVar4 & 0x3f;
        uVar9 = uVar8 >> ((byte)uVar4 & 0x3f);
        uVar10 = uVar9;
        uVar1 = uVar1 >> bVar5 | uVar8 << 0x40 - bVar5;
        if ((uVar4 & 0x40) != 0) {
          uVar10 = 0;
          uVar1 = uVar9;
        }
        uVar8 = uVar10 & 0x3fffffffff;
        uVar4 = (uint)(uVar10 >> 0x20);
        uVar7 = (ushort)(uVar4 >> 6);
        if (uVar8 < 0x2000000000 ||
            uVar8 - 0x2000000000 < (ulonglong)(uVar1 == 0 && (uVar11 == 0 && uVar6 == 0))) {
          if ((uVar1 == 0 && (uVar11 == 0 && uVar6 == 0)) && uVar8 == 0x2000000000) {
            uVar7 = (ushort)(uVar4 >> 6);
            uVar7 = (uVar7 & 1) + uVar7;
          }
        }
        else {
          uVar7 = (short)(uVar4 >> 6) + 1;
        }
      }
      else {
        uVar7 = 0;
      }
    }
  }
  else {
    uVar7 = (ushort)(uVar4 >> 6) & 0x1ff | 0x7e00;
  }
  return in_XMM0_Qa & 0xffffffffffff0000 | (ulonglong)(uVar7 | (ushort)(uVar2 >> 0x30) & 0x8000);
}

