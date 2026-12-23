
undefined1  [16] FUN_14001e154(ulonglong *param_1,ulonglong param_2)

{
  uint *puVar1;
  bool bVar2;
  uint uVar3;
  ulonglong uVar4;
  int iVar5;
  uint uVar6;
  uint uVar7;
  ulonglong uVar8;
  longlong lVar9;
  longlong lVar10;
  ulonglong *puVar11;
  undefined1 extraout_var [12];
  undefined1 extraout_var_00 [12];
  undefined1 auVar12 [16];
  undefined1 auVar13 [16];
  
  uVar3 = 1;
  if ((param_2 != 0) &&
     (uVar7 = 1 << (ulonglong)
                   (0x20U - (int)LZCOUNT(((uint)param_2 + 7 >> 3 & 0x3fff) - 1 & 0xffff) & 0x1f),
     uVar3 = uVar7 & 0x1ffff, (uVar7 & 0x1fff0) != 0)) {
    uVar3 = 0x10;
  }
  uVar7 = (uint)param_2 >> 3 & 0x1fff;
  if ((param_2 & 7) != 0) {
    uVar7 = uVar7 + 1;
  }
  uVar3 = (uVar7 + uVar3) - 1 & -uVar3;
  uVar7 = uVar3 >> 2;
  uVar8 = (ulonglong)uVar7 & 0x3fff;
  lVar10 = uVar8 - 1;
  if (lVar10 == 0 || (uVar7 & 0x3fff) == 0) {
    auVar13 = ZEXT816(0);
    if ((uVar7 & 0x3fff) != 0) {
      if (uVar8 == 1) {
        return ZEXT416((uint)(float)(int)*param_1);
      }
      goto LAB_14001e230;
    }
  }
  else {
    if (uVar8 == 2) {
      return ZEXT416((uint)(float)(longlong)*param_1);
    }
    if (uVar8 == 3) {
      auVar12._0_4_ =
           FUN_14001e318((ulonglong)(uint)*param_1 | *(longlong *)((longlong)param_1 + 4) << 0x20,
                         *(longlong *)((longlong)param_1 + 4) >> 0x20);
      auVar12._4_12_ = extraout_var_00;
      return auVar12;
    }
    if (uVar8 != 4) {
LAB_14001e230:
      uVar8 = (ulonglong)uVar3 & 0xffff;
      iVar5 = (int)uVar8;
      if (iVar5 == 0) {
        lVar9 = 0;
      }
      else {
        uVar3 = *(int *)((longlong)param_1 + lVar10 * 4) >> 0x1f;
        lVar9 = 0;
        do {
          uVar7 = *(uint *)((longlong)param_1 + lVar10 * 4);
          lVar9 = lVar9 + LZCOUNT(uVar7 ^ uVar3);
          if (uVar7 != uVar3) break;
          bVar2 = lVar10 != 0;
          lVar10 = lVar10 + -1;
        } while (bVar2);
      }
      uVar4 = (uVar8 << 3 | 1) - lVar9;
      uVar8 = 0;
      if (0x1a < uVar4) {
        uVar8 = uVar4 - 0x1b;
      }
      uVar4 = uVar8 >> 5;
      uVar3 = (uint)uVar8;
      if (uVar4 != 0) {
        lVar10 = uVar4 << 2;
        puVar11 = param_1;
        do {
          if ((int)*puVar11 != 0) {
            uVar7 = 1;
            goto LAB_14001e2c0;
          }
          lVar10 = lVar10 + -4;
          puVar11 = (ulonglong *)((longlong)puVar11 + 4);
        } while (lVar10 != 0);
      }
      uVar7 = (uint)((*(uint *)((longlong)param_1 + uVar4 * 4) &
                     (-1 << (ulonglong)(uVar3 & 0x1f) ^ 0xffffffffU)) != 0);
LAB_14001e2c0:
      if (iVar5 == 0) {
        param_1 = (ulonglong *)0x1;
      }
      puVar1 = (uint *)((longlong)param_1 + (uVar8 >> 3));
      uVar6 = *puVar1 >> (ulonglong)(uVar3 & 7);
      if (5 < (uVar3 & 7)) {
        uVar6 = (uint)(byte)puVar1[1] << (ulonglong)(0x1b - (uVar3 + 3 & 7) & 0x1f) | uVar6;
      }
      auVar13 = FUN_140014dbc(ZEXT416((uint)(float)((int)((uVar6 | uVar7) << 5) >> 5)),uVar3);
      return auVar13;
    }
    auVar13._0_4_ = FUN_14001e318(*param_1,param_1[1]);
    auVar13._4_12_ = extraout_var;
  }
  return auVar13;
}

