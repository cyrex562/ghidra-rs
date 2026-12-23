
float2 __floatuneihf(uchar *param_1,ulong64 param_2)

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
  float2 fVar11;
  float fVar12;
  undefined1 auVar13 [16];
  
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
    if ((uVar7 & 0x3fff) == 0) {
      return FLOAT_UNKNOWN;
    }
    if (uVar8 != 1) {
LAB_14001d9ac:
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
      if (0xc < uVar4) {
        uVar8 = uVar4 - 0xd;
      }
      uVar4 = uVar8 >> 5;
      uVar2 = (uint)uVar8;
      if (uVar4 != 0) {
        lVar9 = uVar4 << 2;
        piVar10 = (int *)param_1;
        do {
          if (*piVar10 != 0) {
            uVar7 = 1;
            goto LAB_14001da28;
          }
          lVar9 = lVar9 + -4;
          piVar10 = piVar10 + 1;
        } while (lVar9 != 0);
      }
      uVar7 = (uint)((*(uint *)(param_1 + uVar4 * 4) &
                     (-1 << (ulonglong)(uVar2 & 0x1f) ^ 0xffffffffU)) != 0);
LAB_14001da28:
      if ((int)uVar6 == 0) {
        param_1 = (uchar *)0x1;
      }
      uVar5 = (uint)(*(ushort *)(param_1 + (uVar8 >> 3)) >> (uVar8 & 7));
      if ((uVar2 >> 2 & 1) != 0) {
        uVar5 = (uint)(byte)*(ushort *)((longlong)(param_1 + (uVar8 >> 3)) + 2) <<
                (ulonglong)(0xd - (((int)(uVar2 << 0x1d) >> 0x1d) + 5U & 7) & 0x1f) | uVar5;
      }
      fVar11 = ldexp__func_93((float2)(uVar5 & 0x1fff | uVar7),uVar2);
      return fVar11;
    }
    fVar12 = (float)NEON_ucvtf(*(undefined4 *)param_1);
  }
  else if (uVar8 == 2) {
    fVar12 = (float)*(ulonglong *)param_1;
  }
  else {
    if (uVar8 == 3) {
      uVar6 = *(ulonglong *)(param_1 + 4) >> 0x20;
      uVar8 = (ulonglong)*(uint *)param_1 | *(ulonglong *)(param_1 + 4) << 0x20;
    }
    else {
      if (uVar8 != 4) goto LAB_14001d9ac;
      uVar8 = *(ulonglong *)param_1;
      uVar6 = *(ulonglong *)(param_1 + 8);
    }
    auVar13._8_8_ = uVar6;
    auVar13._0_8_ = uVar8;
    fVar12 = __floatuntisf((ulong128)auVar13);
  }
  return (float2)fVar12;
}

