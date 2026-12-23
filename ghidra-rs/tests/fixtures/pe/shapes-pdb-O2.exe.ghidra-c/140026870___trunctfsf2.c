
float __cdecl __trunctfsf2(float16 *param_1)

{
  ulonglong uVar1;
  ulonglong uVar2;
  uint uVar3;
  uint uVar4;
  byte bVar5;
  ulonglong uVar6;
  ulonglong uVar7;
  ulonglong uVar8;
  ulonglong uVar9;
  ulonglong uVar10;
  
  uVar1 = *(ulonglong *)param_1;
  uVar2 = *(ulonglong *)((longlong)param_1 + 8);
  uVar6 = uVar2 & 0x7fffffffffffffff;
  if (uVar6 + 0xc07f000000000000 < uVar6 + 0xbf81000000000000) {
    uVar10 = (ulonglong)((uint)uVar6 & 0x1ffffff);
    uVar4 = (uint)(uVar6 >> 0x19);
    if (uVar10 < 0x1000001 && (ulonglong)(uVar1 != 0) <= 0x1000000 - uVar10) {
      uVar3 = uVar4 + 0x40000000;
      if (uVar10 == 0x1000000 && uVar1 == 0) {
        uVar3 = uVar3 + (uVar4 & 1);
      }
    }
    else {
      uVar3 = uVar4 + 0x40000001;
    }
  }
  else if (uVar6 < 0x7fff000000000001 && (ulonglong)(uVar1 != 0) <= 0x7fff000000000000 - uVar6) {
    uVar3 = 0x7f800000;
    uVar4 = (uint)(ushort)(uVar6 >> 0x30);
    if (uVar4 < 0x407f) {
      uVar4 = 0x3f81 - uVar4;
      uVar3 = 0;
      if (uVar4 < 0x71) {
        uVar7 = uVar2 & 0xffffffffffff | 0x1000000000000;
        bVar5 = (char)(uVar6 >> 0x30) - 1;
        uVar9 = uVar1 << (bVar5 & 0x3f);
        uVar10 = uVar9;
        uVar6 = uVar7 << (bVar5 & 0x3f) | uVar1 >> 0x40 - (bVar5 & 0x3f);
        if ((bVar5 & 0x40) != 0) {
          uVar10 = 0;
          uVar6 = uVar9;
        }
        bVar5 = (byte)uVar4 & 0x3f;
        uVar8 = uVar7 >> ((byte)uVar4 & 0x3f);
        uVar9 = uVar8;
        uVar1 = uVar1 >> bVar5 | uVar7 << 0x40 - bVar5;
        if ((uVar4 & 0x40) != 0) {
          uVar9 = 0;
          uVar1 = uVar8;
        }
        uVar7 = (ulonglong)((uint)uVar9 & 0x1ffffff);
        uVar3 = (uint)(uVar9 >> 0x19);
        if (uVar7 < 0x1000000 ||
            uVar7 - 0x1000000 < (ulonglong)(uVar1 == 0 && (uVar10 == 0 && uVar6 == 0))) {
          if ((uVar1 == 0 && (uVar10 == 0 && uVar6 == 0)) && uVar7 == 0x1000000) {
            uVar3 = (uVar3 & 1) + uVar3;
          }
        }
        else {
          uVar3 = uVar3 + 1;
        }
      }
    }
  }
  else {
    uVar3 = (uint)(uVar6 >> 0x19) & 0x3fffff | 0x7fc00000;
  }
  return (float)((uint)(uVar2 >> 0x20) & 0x80000000 | uVar3);
}

