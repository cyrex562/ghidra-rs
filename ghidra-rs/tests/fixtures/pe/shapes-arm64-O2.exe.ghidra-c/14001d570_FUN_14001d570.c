
undefined1  [16] FUN_14001d570(ulonglong *param_1,ulonglong param_2)

{
  uint *puVar1;
  bool bVar2;
  longlong lVar3;
  ulonglong uVar4;
  uint uVar5;
  ulonglong uVar6;
  uint uVar7;
  ulonglong uVar8;
  longlong lVar9;
  int *piVar10;
  ulonglong *puVar11;
  uint uVar12;
  undefined1 extraout_var [12];
  undefined1 extraout_var_00 [12];
  undefined1 auVar13 [16];
  undefined1 auVar14 [16];
  
  uVar12 = 1;
  if ((param_2 != 0) &&
     (uVar7 = 1 << (ulonglong)
                   (0x20U - (int)LZCOUNT(((uint)param_2 + 7 >> 3 & 0x3fff) - 1 & 0xffff) & 0x1f),
     uVar12 = uVar7 & 0x1ffff, (uVar7 & 0x1fff0) != 0)) {
    uVar12 = 0x10;
  }
  uVar7 = (uint)param_2 >> 3 & 0x1fff;
  if ((param_2 & 7) != 0) {
    uVar7 = uVar7 + 1;
  }
  uVar12 = (uVar7 + uVar12) - 1 & -uVar12;
  uVar7 = uVar12 >> 2;
  uVar8 = (ulonglong)uVar7 & 0x3fff;
  if (uVar8 - 1 == 0 || (uVar7 & 0x3fff) == 0) {
    auVar14 = ZEXT816(0);
    if ((uVar7 & 0x3fff) != 0) {
      if (uVar8 == 1) {
        uVar12 = NEON_ucvtf((int)*param_1);
        return ZEXT416(uVar12);
      }
      goto LAB_14001d64c;
    }
  }
  else {
    if (uVar8 == 2) {
      return ZEXT416((uint)(float)*param_1);
    }
    if (uVar8 == 3) {
      auVar13._0_4_ =
           FUN_14001d70c((ulonglong)(uint)*param_1 | *(ulonglong *)((longlong)param_1 + 4) << 0x20,
                         *(ulonglong *)((longlong)param_1 + 4) >> 0x20);
      auVar13._4_12_ = extraout_var_00;
      return auVar13;
    }
    if (uVar8 != 4) {
LAB_14001d64c:
      lVar9 = 0;
      uVar6 = (ulonglong)uVar12 & 0xffff;
      if ((int)uVar6 != 0) {
        piVar10 = (int *)(uVar6 + (longlong)param_1);
        lVar3 = uVar8 - 1;
        do {
          piVar10 = piVar10 + -1;
          lVar9 = lVar9 + LZCOUNT(*piVar10);
          if (*piVar10 != 0) break;
          bVar2 = lVar3 != 0;
          lVar3 = lVar3 + -1;
        } while (bVar2);
      }
      uVar4 = uVar6 * 8 - lVar9;
      uVar8 = 0;
      if (0x19 < uVar4) {
        uVar8 = uVar4 - 0x1a;
      }
      uVar4 = uVar8 >> 5;
      uVar12 = (uint)uVar8;
      if (uVar4 != 0) {
        lVar9 = uVar4 << 2;
        puVar11 = param_1;
        do {
          if ((int)*puVar11 != 0) {
            uVar7 = 1;
            goto LAB_14001d6c8;
          }
          lVar9 = lVar9 + -4;
          puVar11 = (ulonglong *)((longlong)puVar11 + 4);
        } while (lVar9 != 0);
      }
      uVar7 = (uint)((*(uint *)((longlong)param_1 + uVar4 * 4) &
                     (-1 << (ulonglong)(uVar12 & 0x1f) ^ 0xffffffffU)) != 0);
LAB_14001d6c8:
      if ((int)uVar6 == 0) {
        param_1 = (ulonglong *)0x1;
      }
      puVar1 = (uint *)((longlong)param_1 + (uVar8 >> 3));
      uVar5 = *puVar1 >> (ulonglong)(uVar12 & 7);
      if ((~uVar12 & 7) == 0) {
        uVar5 = uVar5 + (uint)(byte)puVar1[1] * 0x2000000;
      }
      auVar14 = FUN_14001572c(ZEXT416((uint)(float)(uVar5 & 0x3ffffff | uVar7)),uVar12);
      return auVar14;
    }
    auVar14._0_4_ = FUN_14001d70c(*param_1,param_1[1]);
    auVar14._4_12_ = extraout_var;
  }
  return auVar14;
}

