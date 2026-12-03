
ulonglong FUN_14001ef70(ulonglong param_1,ulonglong param_2)

{
  uint uVar1;
  uint uVar2;
  int iVar3;
  uint uVar4;
  uint uVar5;
  uint uVar6;
  uint uVar7;
  uint uVar8;
  uint uVar9;
  
  uVar1 = (uint)param_1;
  uVar2 = uVar1 & 0x7fffffff;
  uVar7 = (uint)param_2;
  uVar4 = uVar7 & 0x7fffffff;
  if (uVar4 + 0x80800000 < 0x80800001 || uVar2 + 0x80800000 < 0x80800001) {
    if (0x7f800000 < uVar2) {
      return (ulonglong)(uVar1 | 0x400000);
    }
    if (0x7f800000 < uVar4) {
      return (ulonglong)(uVar7 | 0x400000);
    }
    if (uVar2 == 0x7f800000) {
      if (SBORROW4(0,uVar7 ^ uVar1)) {
        param_1 = SUB168(ZEXT416(0x7fc00000),0);
      }
      return param_1;
    }
    if (uVar4 == 0x7f800000) {
      return param_2;
    }
    if ((param_1 & 0x7fffffff) == 0) {
      if ((param_2 & 0x7fffffff) == 0) {
        return (ulonglong)(uVar7 & uVar1);
      }
      return param_2;
    }
    if ((param_2 & 0x7fffffff) == 0) {
      return param_1;
    }
  }
  uVar5 = uVar1;
  uVar8 = uVar7;
  if (uVar2 < uVar4) {
    uVar5 = uVar7;
    uVar8 = uVar1;
    param_2 = param_1;
  }
  uVar2 = uVar5 & 0x7fffff;
  uVar6 = uVar8 >> 0x17 & 0xff;
  uVar4 = uVar5 >> 0x17 & 0xff;
  if (uVar4 == 0) {
    uVar4 = 0x1f;
    if (uVar2 != 0) {
      for (; uVar2 >> uVar4 == 0; uVar4 = uVar4 - 1) {
      }
    }
    uVar4 = (uVar4 ^ 0x1f) + 0x38 & 0x3f;
    uVar2 = uVar2 << ((byte)uVar4 & 0x1f);
    uVar4 = 1 - uVar4;
  }
  uVar9 = uVar8 & 0x7fffff;
  if (uVar6 == 0) {
    uVar6 = 0x1f;
    if ((param_2 & 0x7fffff) != 0) {
      for (; (uVar8 & 0x7fffff) >> uVar6 == 0; uVar6 = uVar6 - 1) {
      }
    }
    uVar6 = (uVar6 ^ 0x1f) + 0x38 & 0x3f;
    uVar9 = (uVar8 & 0x7fffff) << ((byte)uVar6 & 0x1f);
    uVar6 = 1 - uVar6;
  }
  uVar8 = uVar9 << 3 | 0x4000000;
  uVar6 = uVar4 - uVar6;
  if (uVar6 == 0) {
LAB_14001f0a6:
    uVar9 = uVar8;
  }
  else {
    uVar9 = 1;
    if (uVar6 < 0x20) {
      uVar8 = uVar8 >> ((byte)uVar6 & 0x1f) | (uint)(uVar8 << (-(byte)uVar6 & 0x1f) != 0);
      goto LAB_14001f0a6;
    }
  }
  uVar5 = uVar5 & 0x80000000;
  uVar2 = uVar2 << 3 | 0x4000000;
  if ((int)(uVar7 ^ uVar1) < 0) {
    uVar2 = uVar2 - uVar9;
    if (uVar2 == 0) {
      return 0;
    }
    if (uVar2 < 0x4000000) {
      uVar1 = 0x1f;
      if (uVar2 != 0) {
        for (; uVar2 >> uVar1 == 0; uVar1 = uVar1 - 1) {
        }
      }
      iVar3 = (uVar1 ^ 0x1f) - 5;
      uVar2 = uVar2 << ((byte)iVar3 & 0x1f);
      uVar4 = uVar4 - iVar3;
      goto LAB_14001f161;
    }
  }
  else {
    uVar2 = uVar2 + uVar9;
    if ((uVar2 & 0x8000000) != 0) {
      uVar2 = uVar2 >> 1 | uVar9 & 1;
      uVar4 = uVar4 + 1;
    }
  }
  if (0xfe < (int)uVar4) {
    return (ulonglong)(uVar5 | 0x7f800000);
  }
LAB_14001f161:
  if ((int)uVar4 < 1) {
    uVar5 = uVar2 >> (4U - (char)uVar4 & 0x1f) | uVar5;
  }
  else {
    uVar5 = ((uVar4 << 0x17 | uVar2 >> 3 & 0x7fffff | uVar5) + 1) - (uint)((uVar2 & 7) < 5);
    uVar5 = ((uVar2 & 7) == 4 & uVar5) + uVar5;
  }
  return (ulonglong)uVar5;
}

