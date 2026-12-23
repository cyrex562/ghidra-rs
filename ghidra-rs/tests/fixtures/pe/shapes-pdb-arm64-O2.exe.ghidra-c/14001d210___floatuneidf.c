
double __floatuneidf(uchar *param_1,ulong64 param_2)

{
  bool bVar1;
  uint uVar2;
  uint uVar3;
  longlong lVar4;
  ulonglong uVar5;
  ulonglong uVar6;
  ulonglong uVar7;
  longlong lVar8;
  int *piVar9;
  double dVar10;
  undefined1 auVar11 [16];
  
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
  uVar7 = (ulonglong)uVar2 & 0x3fff;
  if (uVar7 - 1 == 0 || (uVar2 & 0x3fff) == 0) {
    dVar10 = 0.0;
    if ((uVar2 & 0x3fff) != 0) {
      if (uVar7 == 1) {
        dVar10 = (double)NEON_ucvtf((ulonglong)*(uint *)param_1);
        return dVar10;
      }
      goto LAB_14001d2ec;
    }
  }
  else {
    if (uVar7 == 2) {
      dVar10 = (double)NEON_ucvtf(*(undefined8 *)param_1);
      return dVar10;
    }
    if (uVar7 == 3) {
      auVar11._8_8_ = *(ulonglong *)(param_1 + 4) >> 0x20;
      auVar11._0_8_ = (ulonglong)*(uint *)param_1 | *(ulonglong *)(param_1 + 4) << 0x20;
      dVar10 = __floatuntidf((ulong128)auVar11);
      return dVar10;
    }
    if (uVar7 != 4) {
LAB_14001d2ec:
      lVar8 = 0;
      uVar6 = (ulonglong)uVar3 & 0xffff;
      if ((int)uVar6 != 0) {
        piVar9 = (int *)(param_1 + uVar6);
        lVar4 = uVar7 - 1;
        do {
          piVar9 = piVar9 + -1;
          lVar8 = lVar8 + LZCOUNT(*piVar9);
          if (*piVar9 != 0) break;
          bVar1 = lVar4 != 0;
          lVar4 = lVar4 + -1;
        } while (bVar1);
      }
      uVar5 = uVar6 * 8 - lVar8;
      uVar7 = 0;
      if (0x36 < uVar5) {
        uVar7 = uVar5 - 0x37;
      }
      uVar5 = uVar7 >> 5;
      uVar3 = (uint)uVar7;
      if (uVar5 != 0) {
        lVar8 = uVar5 << 2;
        piVar9 = (int *)param_1;
        do {
          if (*piVar9 != 0) {
            uVar5 = 1;
            goto LAB_14001d368;
          }
          lVar8 = lVar8 + -4;
          piVar9 = piVar9 + 1;
        } while (lVar8 != 0);
      }
      uVar5 = (ulonglong)
              ((*(uint *)(param_1 + uVar5 * 4) & (-1 << (ulonglong)(uVar3 & 0x1f) ^ 0xffffffffU)) !=
              0);
LAB_14001d368:
      if ((int)uVar6 == 0) {
        param_1 = (uchar *)0x1;
      }
      uVar6 = (ulonglong)(*(uint7 *)(param_1 + (uVar7 >> 3)) >> (uVar7 & 7));
      if (1 < (uVar3 & 7)) {
        uVar6 = (ulonglong)*(byte *)((longlong)(param_1 + (uVar7 >> 3)) + 7) <<
                (uVar3 - 1 & 7 ^ 0x37) | uVar6;
      }
      dVar10 = ldexp__func_35((double)(uVar6 & 0x7fffffffffffff | uVar5),uVar3);
      return dVar10;
    }
    dVar10 = __floatuntidf((ulong128)*(undefined1 (*) [16])param_1);
  }
  return dVar10;
}

