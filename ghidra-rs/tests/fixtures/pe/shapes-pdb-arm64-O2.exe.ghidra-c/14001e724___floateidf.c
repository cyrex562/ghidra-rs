
double __floateidf(uchar *param_1,ulong64 param_2)

{
  bool bVar1;
  uint uVar2;
  uint uVar3;
  longlong lVar4;
  ulonglong uVar5;
  int iVar6;
  ulonglong uVar7;
  ulonglong uVar8;
  longlong lVar9;
  longlong lVar10;
  int *piVar11;
  double dVar12;
  undefined1 auVar13 [16];
  
  uVar3 = 1;
  if ((param_2 != 0) &&
     (uVar2 = 1 << (ulonglong)
                   (0x20U - (int)LZCOUNT(((uint)param_2 + 7 >> 3 & 0x3fff) - 1 & 0xffff) & 0x1f),
     uVar3 = uVar2 & 0x1ffff, (uVar2 & 0x1fff0) != 0)) {
    uVar3 = 0x10;
  }
  uVar2 = (uint)param_2 >> 3 & 0x1fff;
  if ((param_2 & 7) != 0) {
    uVar2 = uVar2 + 1;
  }
  uVar3 = (uVar2 + uVar3) - 1 & -uVar3;
  uVar2 = uVar3 >> 2;
  uVar8 = (ulonglong)uVar2 & 0x3fff;
  lVar10 = uVar8 - 1;
  if (lVar10 == 0 || (uVar2 & 0x3fff) == 0) {
    dVar12 = 0.0;
    if ((uVar2 & 0x3fff) != 0) {
      if (uVar8 == 1) {
        return (double)*(int *)param_1;
      }
      goto LAB_14001e800;
    }
  }
  else {
    if (uVar8 == 2) {
      return (double)*(longlong *)param_1;
    }
    if (uVar8 == 3) {
      auVar13._0_8_ = (ulonglong)*(uint *)param_1 | *(longlong *)(param_1 + 4) << 0x20;
      auVar13._8_8_ = *(longlong *)(param_1 + 4) >> 0x20;
      dVar12 = __floattidf((ulong128)auVar13);
      return dVar12;
    }
    if (uVar8 != 4) {
LAB_14001e800:
      uVar8 = (ulonglong)uVar3 & 0xffff;
      iVar6 = (int)uVar8;
      if (iVar6 == 0) {
        lVar9 = 0;
      }
      else {
        lVar9 = 0;
        lVar4 = lVar10;
        do {
          lVar9 = lVar9 + LZCOUNT(*(uint *)(param_1 + lVar4 * 4) ^
                                  *(int *)(param_1 + lVar10 * 4) >> 0x1f);
          if (*(uint *)(param_1 + lVar4 * 4) != *(int *)(param_1 + lVar10 * 4) >> 0x1f) break;
          bVar1 = lVar4 != 0;
          lVar4 = lVar4 + -1;
        } while (bVar1);
      }
      uVar5 = (uVar8 << 3 | 1) - lVar9;
      uVar8 = 0;
      if (0x37 < uVar5) {
        uVar8 = uVar5 - 0x38;
      }
      uVar5 = uVar8 >> 5;
      uVar3 = (uint)uVar8;
      if (uVar5 != 0) {
        lVar10 = uVar5 << 2;
        piVar11 = (int *)param_1;
        do {
          if (*piVar11 != 0) {
            uVar5 = 1;
            goto LAB_14001e890;
          }
          lVar10 = lVar10 + -4;
          piVar11 = piVar11 + 1;
        } while (lVar10 != 0);
      }
      uVar5 = (ulonglong)
              ((*(uint *)(param_1 + uVar5 * 4) & (-1 << (ulonglong)(uVar3 & 0x1f) ^ 0xffffffffU)) !=
              0);
LAB_14001e890:
      if (iVar6 == 0) {
        param_1 = (uchar *)0x1;
      }
      uVar7 = (ulonglong)(*(uint7 *)(param_1 + (uVar8 >> 3)) >> (uVar8 & 7));
      if ((uVar8 & 7) != 0) {
        uVar7 = (ulonglong)*(byte *)((longlong)(param_1 + (uVar8 >> 3)) + 7) <<
                ((ulonglong)(0x38 - (uVar3 & 7)) & 0x3f) | uVar7;
      }
      dVar12 = ldexp__func_35((double)((longlong)((uVar7 | uVar5) << 8) >> 8),uVar3);
      return dVar12;
    }
    dVar12 = __floattidf((ulong128)*(undefined1 (*) [16])param_1);
  }
  return dVar12;
}

