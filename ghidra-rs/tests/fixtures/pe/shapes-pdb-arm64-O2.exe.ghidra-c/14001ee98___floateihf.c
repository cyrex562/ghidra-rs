
float2 __floateihf(uchar *param_1,ulong64 param_2)

{
  bool bVar1;
  uint uVar2;
  longlong lVar3;
  ulonglong uVar4;
  int iVar5;
  uint uVar6;
  uint uVar7;
  ulonglong uVar8;
  longlong lVar9;
  longlong lVar10;
  int *piVar11;
  float2 fVar12;
  float fVar13;
  undefined1 auVar14 [16];
  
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
  lVar10 = uVar8 - 1;
  if (lVar10 == 0 || (uVar7 & 0x3fff) == 0) {
    if ((uVar7 & 0x3fff) == 0) {
      return FLOAT_UNKNOWN;
    }
    if (uVar8 != 1) {
LAB_14001ef68:
      uVar8 = (ulonglong)uVar2 & 0xffff;
      iVar5 = (int)uVar8;
      if (iVar5 == 0) {
        lVar9 = 0;
      }
      else {
        lVar9 = 0;
        lVar3 = lVar10;
        do {
          lVar9 = lVar9 + LZCOUNT(*(uint *)(param_1 + lVar3 * 4) ^
                                  *(int *)(param_1 + lVar10 * 4) >> 0x1f);
          if (*(uint *)(param_1 + lVar3 * 4) != *(int *)(param_1 + lVar10 * 4) >> 0x1f) break;
          bVar1 = lVar3 != 0;
          lVar3 = lVar3 + -1;
        } while (bVar1);
      }
      uVar4 = (uVar8 << 3 | 1) - lVar9;
      uVar8 = 0;
      if (0xd < uVar4) {
        uVar8 = uVar4 - 0xe;
      }
      uVar4 = uVar8 >> 5;
      uVar2 = (uint)uVar8;
      if (uVar4 != 0) {
        lVar10 = uVar4 << 2;
        piVar11 = (int *)param_1;
        do {
          if (*piVar11 != 0) {
            uVar7 = 1;
            goto LAB_14001eff8;
          }
          lVar10 = lVar10 + -4;
          piVar11 = piVar11 + 1;
        } while (lVar10 != 0);
      }
      uVar7 = (uint)((*(uint *)(param_1 + uVar4 * 4) &
                     (-1 << (ulonglong)(uVar2 & 0x1f) ^ 0xffffffffU)) != 0);
LAB_14001eff8:
      if (iVar5 == 0) {
        param_1 = (uchar *)0x1;
      }
      uVar6 = (uint)(*(ushort *)(param_1 + (uVar8 >> 3)) >> (uVar8 & 7));
      if (2 < (uVar2 & 7)) {
        uVar6 = (uint)(byte)*(ushort *)((longlong)(param_1 + (uVar8 >> 3)) + 2) <<
                (ulonglong)(0xe - (uVar2 + 6 & 7) & 0x1f) | uVar6;
      }
      fVar12 = ldexp__func_93((float2)((int)((uVar6 | uVar7) << 0x12) >> 0x12),uVar2);
      return fVar12;
    }
    fVar13 = (float)*(int *)param_1;
  }
  else if (uVar8 == 2) {
    fVar13 = (float)*(longlong *)param_1;
  }
  else {
    if (uVar8 == 3) {
      uVar8 = (ulonglong)*(uint *)param_1 | *(longlong *)(param_1 + 4) << 0x20;
      lVar10 = *(longlong *)(param_1 + 4) >> 0x20;
    }
    else {
      if (uVar8 != 4) goto LAB_14001ef68;
      uVar8 = *(ulonglong *)param_1;
      lVar10 = *(longlong *)(param_1 + 8);
    }
    auVar14._8_8_ = lVar10;
    auVar14._0_8_ = uVar8;
    fVar13 = __floattisf((ulong128)auVar14);
  }
  return (float2)fVar13;
}

