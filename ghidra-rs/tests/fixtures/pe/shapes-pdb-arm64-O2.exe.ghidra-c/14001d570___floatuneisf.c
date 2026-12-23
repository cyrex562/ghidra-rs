
float __floatuneisf(uchar *param_1,ulong64 param_2)

{
  bool bVar1;
  uint uVar2;
  longlong lVar3;
  ulonglong uVar4;
  uint uVar5;
  ulonglong uVar6;
  uint uVar7;
  ulonglong uVar8;
  longlong lVar9;
  int *piVar10;
  float fVar11;
  undefined1 auVar12 [16];
  
  uVar2 = 1;
  if ((param_2 != 0) &&
     (uVar7 = 1 << (ulonglong)
                   (0x20U - (int)LZCOUNT(((uint)param_2 + 7 >> 3 & 0x3fff) - 1 & 0xffff) & 0x1f),
     uVar2 = uVar7 & 0x1ffff, (uVar7 & 0x1fff0) != 0)) {
    uVar2 = 0x10;
  }
  uVar7 = (uint)param_2 >> 3 & 0x1fff;
  if ((param_2 & 7) != 0) {
    uVar7 = uVar7 + 1;
  }
  uVar2 = (uVar7 + uVar2) - 1 & -uVar2;
  uVar7 = uVar2 >> 2;
  uVar8 = (ulonglong)uVar7 & 0x3fff;
  if (uVar8 - 1 == 0 || (uVar7 & 0x3fff) == 0) {
    fVar11 = 0.0;
    if ((uVar7 & 0x3fff) != 0) {
      if (uVar8 == 1) {
        fVar11 = (float)NEON_ucvtf(*(undefined4 *)param_1);
        return fVar11;
      }
      goto LAB_14001d64c;
    }
  }
  else {
    if (uVar8 == 2) {
      return (float)*(ulonglong *)param_1;
    }
    if (uVar8 == 3) {
      auVar12._8_8_ = *(ulonglong *)(param_1 + 4) >> 0x20;
      auVar12._0_8_ = (ulonglong)*(uint *)param_1 | *(ulonglong *)(param_1 + 4) << 0x20;
      fVar11 = __floatuntisf((ulong128)auVar12);
      return fVar11;
    }
    if (uVar8 != 4) {
LAB_14001d64c:
      lVar9 = 0;
      uVar6 = (ulonglong)uVar2 & 0xffff;
      if ((int)uVar6 != 0) {
        piVar10 = (int *)(param_1 + uVar6);
        lVar3 = uVar8 - 1;
        do {
          piVar10 = piVar10 + -1;
          lVar9 = lVar9 + LZCOUNT(*piVar10);
          if (*piVar10 != 0) break;
          bVar1 = lVar3 != 0;
          lVar3 = lVar3 + -1;
        } while (bVar1);
      }
      uVar4 = uVar6 * 8 - lVar9;
      uVar8 = 0;
      if (0x19 < uVar4) {
        uVar8 = uVar4 - 0x1a;
      }
      uVar4 = uVar8 >> 5;
      uVar2 = (uint)uVar8;
      if (uVar4 != 0) {
        lVar9 = uVar4 << 2;
        piVar10 = (int *)param_1;
        do {
          if (*piVar10 != 0) {
            uVar7 = 1;
            goto LAB_14001d6c8;
          }
          lVar9 = lVar9 + -4;
          piVar10 = piVar10 + 1;
        } while (lVar9 != 0);
      }
      uVar7 = (uint)((*(uint *)(param_1 + uVar4 * 4) &
                     (-1 << (ulonglong)(uVar2 & 0x1f) ^ 0xffffffffU)) != 0);
LAB_14001d6c8:
      if ((int)uVar6 == 0) {
        param_1 = (uchar *)0x1;
      }
      uVar5 = *(uint *)(param_1 + (uVar8 >> 3)) >> (ulonglong)(uVar2 & 7);
      if ((~uVar2 & 7) == 0) {
        uVar5 = uVar5 + (uint)(byte)*(uint *)((longlong)(param_1 + (uVar8 >> 3)) + 4) * 0x2000000;
      }
      fVar11 = ldexp__func_89((float)(uVar5 & 0x3ffffff | uVar7),uVar2);
      return fVar11;
    }
    fVar11 = __floatuntisf((ulong128)*(undefined1 (*) [16])param_1);
  }
  return fVar11;
}

