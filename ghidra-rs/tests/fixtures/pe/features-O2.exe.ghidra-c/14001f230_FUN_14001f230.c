
uint FUN_14001f230(uint param_1,uint param_2)

{
  uint uVar1;
  uint uVar2;
  byte bVar3;
  byte bVar4;
  uint uVar5;
  int iVar6;
  uint uVar7;
  uint uVar8;
  uint uVar9;
  uint uVar10;
  ulonglong uVar11;
  uint uVar12;
  int iVar13;
  
  uVar2 = param_1 >> 0x17 & 0xff;
  uVar5 = param_2 >> 0x17 & 0xff;
  uVar9 = (param_2 ^ param_1) & 0x80000000;
  uVar12 = param_1 & 0x7fffff;
  uVar10 = param_2 & 0x7fffff;
  iVar13 = 0;
  if (uVar5 - 0xff < 0xffffff02 || uVar2 - 0xff < 0xffffff02) {
    uVar8 = param_1 & 0x7fffffff;
    if (0x7f800000 < uVar8) {
      return param_1 | 0x400000;
    }
    uVar7 = param_2 & 0x7fffffff;
    if (0x7f800000 < uVar7) {
      return param_2 | 0x400000;
    }
    uVar1 = uVar7;
    if ((uVar8 == 0x7f800000) || (uVar1 = uVar8, uVar7 == 0x7f800000)) {
      if (uVar1 == 0) {
        return 0x7fc00000;
      }
      goto LAB_14001f3c9;
    }
    if (uVar8 == 0) {
      return uVar9;
    }
    if (uVar7 == 0) {
      return uVar9;
    }
    iVar13 = 0;
    if (uVar8 < 0x800000) {
      uVar8 = 0x1f;
      if (uVar12 != 0) {
        for (; uVar12 >> uVar8 == 0; uVar8 = uVar8 - 1) {
        }
      }
      uVar8 = (uVar8 ^ 0x1f) + 0x38 & 0x3f;
      uVar12 = uVar12 << ((byte)uVar8 & 0x1f);
      iVar13 = 1 - uVar8;
    }
    if (uVar7 < 0x800000) {
      uVar8 = 0x1f;
      if (uVar10 != 0) {
        for (; uVar10 >> uVar8 == 0; uVar8 = uVar8 - 1) {
        }
      }
      uVar8 = (uVar8 ^ 0x1f) + 0x38 & 0x3f;
      uVar10 = uVar10 << ((byte)uVar8 & 0x1f);
      iVar13 = (iVar13 - uVar8) + 1;
    }
  }
  uVar11 = (ulonglong)(uVar10 << 8 | 0x80000000) * (ulonglong)(uVar12 | 0x800000);
  uVar10 = (uint)(uVar11 >> 0x20);
  iVar13 = iVar13 + uVar2 + uVar5;
  iVar6 = iVar13 + -0x7f;
  if ((uVar11 >> 0x20 & 0x800000) == 0) {
    uVar10 = uVar10 << 1 | (uint)uVar11 >> 0x1f;
    uVar11 = (ulonglong)((uint)uVar11 * 2);
  }
  else {
    iVar6 = iVar13 + -0x7e;
  }
  if (iVar6 < 0xff) {
    uVar2 = (uint)uVar11;
    if (iVar6 < 1) {
      if (0x1f < 1U - iVar6) {
        return uVar9;
      }
      bVar4 = (char)iVar6 - 1;
      bVar3 = (byte)(1U - iVar6);
      uVar5 = uVar10 >> (bVar3 & 0x1f);
      uVar2 = (uint)(uVar2 << (bVar4 & 0x1f) != 0) |
              uVar2 >> (bVar3 & 0x1f) | uVar10 << (bVar4 & 0x1f);
    }
    else {
      uVar5 = iVar6 << 0x17 | uVar10 & 0x7fffff;
    }
    uVar5 = (uVar5 + 1) - (uint)(uVar2 < 0x80000001);
    return (SBORROW4(0,uVar2) & uVar5) + uVar5 | uVar9;
  }
LAB_14001f3c9:
  return uVar9 | 0x7f800000;
}

