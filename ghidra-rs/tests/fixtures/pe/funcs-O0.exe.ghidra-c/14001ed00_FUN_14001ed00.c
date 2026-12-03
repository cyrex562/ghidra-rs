
ulonglong FUN_14001ed00(ulonglong param_1,ulonglong param_2)

{
  byte bVar1;
  int iVar2;
  ulonglong uVar3;
  ulonglong uVar4;
  ulonglong uVar5;
  ulonglong uVar6;
  uint uVar7;
  uint uVar8;
  ulonglong uVar9;
  longlong lVar10;
  
  uVar4 = param_1 & 0x7fffffffffffffff;
  uVar3 = param_2 & 0x7fffffffffffffff;
  if ((uVar4 + 0x8010000000000000 < 0x8010000000000001) ||
     (uVar3 + 0x8010000000000000 < 0x8010000000000001)) {
    if (0x7ff0000000000000 < uVar4) {
      return param_1 | 0x8000000000000;
    }
    if (0x7ff0000000000000 < uVar3) {
      return param_2 | 0x8000000000000;
    }
    if (uVar4 == 0x7ff0000000000000) {
      if (SBORROW8(0,param_2 ^ param_1)) {
        param_1 = 0x7ff8000000000000;
      }
      return param_1;
    }
    if (uVar3 == 0x7ff0000000000000) {
      return param_2;
    }
    if (uVar4 == 0) {
      if (uVar3 == 0) {
        return param_2 & param_1;
      }
      return param_2;
    }
    if (uVar3 == 0) {
      return param_1;
    }
  }
  uVar5 = param_1;
  uVar6 = param_2;
  if (uVar4 < uVar3) {
    uVar5 = param_2;
    uVar6 = param_1;
  }
  uVar7 = (uint)(uVar6 >> 0x34) & 0x7ff;
  uVar3 = uVar5 & 0xfffffffffffff;
  uVar8 = (uint)(uVar5 >> 0x34) & 0x7ff;
  if (uVar8 == 0) {
    lVar10 = 0x3f;
    if (uVar3 != 0) {
      for (; uVar3 >> lVar10 == 0; lVar10 = lVar10 + -1) {
      }
    }
    bVar1 = ((byte)lVar10 ^ 0x3f) + 0x75;
    uVar3 = uVar3 << (bVar1 & 0x3f);
    uVar8 = 1 - (bVar1 & 0x7f);
  }
  uVar9 = (ulonglong)uVar8;
  uVar4 = uVar6 & 0xfffffffffffff;
  if (uVar7 == 0) {
    uVar4 = uVar6 & 0xfffffffffffff;
    lVar10 = 0x3f;
    if (uVar4 != 0) {
      for (; uVar4 >> lVar10 == 0; lVar10 = lVar10 + -1) {
      }
    }
    bVar1 = ((byte)lVar10 ^ 0x3f) + 0x75;
    uVar4 = uVar4 << (bVar1 & 0x3f);
    uVar7 = 1 - (bVar1 & 0x7f);
  }
  uVar6 = uVar4 << 3 | 0x80000000000000;
  uVar7 = uVar8 - uVar7;
  uVar4 = uVar6;
  if ((uVar7 != 0) && (uVar4 = 1, uVar7 < 0x40)) {
    uVar4 = uVar6 >> ((byte)uVar7 & 0x3f) | (ulonglong)(uVar6 << (-(byte)uVar7 & 0x3f) != 0);
  }
  uVar5 = uVar5 & 0x8000000000000000;
  uVar3 = uVar3 << 3 | 0x80000000000000;
  if ((longlong)(param_2 ^ param_1) < 0) {
    uVar3 = uVar3 - uVar4;
    if (uVar3 == 0) {
      return 0;
    }
    if (uVar3 < 0x80000000000000) {
      lVar10 = 0x3f;
      if (uVar3 != 0) {
        for (; uVar3 >> lVar10 == 0; lVar10 = lVar10 + -1) {
        }
      }
      iVar2 = ((uint)lVar10 ^ 0x3f) - 8;
      uVar3 = uVar3 << ((byte)iVar2 & 0x3f);
      uVar9 = (ulonglong)(uVar8 - iVar2);
      goto LAB_14001eef4;
    }
  }
  else {
    uVar3 = uVar3 + uVar4;
    if ((uVar3 >> 0x38 & 1) != 0) {
      uVar3 = uVar3 >> 1 | (ulonglong)((uint)uVar4 & 1);
      uVar9 = (ulonglong)(uVar8 + 1);
    }
  }
  if (0x7fe < (int)uVar9) {
    return uVar5 | 0x7ff0000000000000;
  }
LAB_14001eef4:
  if ((int)uVar9 < 1) {
    uVar5 = uVar3 >> (4U - (char)uVar9 & 0x3f) | uVar5;
  }
  else {
    uVar7 = (uint)uVar3 & 7;
    lVar10 = ((uVar9 << 0x34 | uVar3 >> 3 & 0xfffffffffffff | uVar5) + 1) - (ulonglong)(uVar7 < 5);
    uVar5 = (ulonglong)((uint)(uVar7 == 4) & (uint)lVar10) + lVar10;
  }
  return uVar5;
}

