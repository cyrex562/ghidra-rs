
undefined1  [16] FUN_18001d000(ulonglong *param_1,ulonglong param_2)

{
  uint7 *puVar1;
  bool bVar2;
  uint uVar3;
  uint uVar4;
  longlong lVar5;
  ulonglong uVar6;
  ulonglong uVar7;
  ulonglong uVar8;
  longlong lVar9;
  int *piVar10;
  ulonglong *puVar11;
  undefined1 auVar12 [16];
  undefined1 auVar13 [16];
  undefined1 auVar14 [16];
  
  uVar4 = 1;
  if ((param_2 != 0) &&
     (uVar3 = 1 << (ulonglong)
                   (0x20U - (int)LZCOUNT(((uint)param_2 + 7 >> 3 & 0x3fff) - 1 & 0xffff) & 0x1f),
     uVar4 = uVar3 & 0x1ffff, (uVar3 & 0x1fff0) != 0)) {
    uVar4 = 0x10;
  }
  uVar3 = (uint)param_2 >> 3 & 0x1fff;
  if ((param_2 & 7) != 0) {
    uVar3 = uVar3 + 1;
  }
  uVar4 = (uVar3 + uVar4) - 1 & -uVar4;
  uVar3 = uVar4 >> 2;
  uVar8 = (ulonglong)uVar3 & 0x3fff;
  if (uVar8 - 1 == 0 || (uVar3 & 0x3fff) == 0) {
    auVar12 = ZEXT816(0);
    if ((uVar3 & 0x3fff) != 0) {
      if (uVar8 == 1) {
        auVar12._0_8_ = NEON_ucvtf((ulonglong)(uint)*param_1);
        auVar12._8_8_ = 0;
        return auVar12;
      }
      goto LAB_18001d0dc;
    }
  }
  else {
    if (uVar8 == 2) {
      auVar13._0_8_ = NEON_ucvtf(*param_1);
      auVar13._8_8_ = 0;
      return auVar13;
    }
    if (uVar8 == 3) {
      auVar12 = FUN_18001d1c8((ulonglong)(uint)*param_1 |
                              *(ulonglong *)((longlong)param_1 + 4) << 0x20,
                              *(ulonglong *)((longlong)param_1 + 4) >> 0x20);
      return auVar12;
    }
    if (uVar8 != 4) {
LAB_18001d0dc:
      lVar9 = 0;
      uVar7 = (ulonglong)uVar4 & 0xffff;
      if ((int)uVar7 != 0) {
        piVar10 = (int *)(uVar7 + (longlong)param_1);
        lVar5 = uVar8 - 1;
        do {
          piVar10 = piVar10 + -1;
          lVar9 = lVar9 + LZCOUNT(*piVar10);
          if (*piVar10 != 0) break;
          bVar2 = lVar5 != 0;
          lVar5 = lVar5 + -1;
        } while (bVar2);
      }
      uVar6 = uVar7 * 8 - lVar9;
      uVar8 = 0;
      if (0x36 < uVar6) {
        uVar8 = uVar6 - 0x37;
      }
      uVar6 = uVar8 >> 5;
      uVar4 = (uint)uVar8;
      if (uVar6 != 0) {
        lVar9 = uVar6 << 2;
        puVar11 = param_1;
        do {
          if ((int)*puVar11 != 0) {
            uVar6 = 1;
            goto LAB_18001d158;
          }
          lVar9 = lVar9 + -4;
          puVar11 = (ulonglong *)((longlong)puVar11 + 4);
        } while (lVar9 != 0);
      }
      uVar6 = (ulonglong)
              ((*(uint *)((longlong)param_1 + uVar6 * 4) &
               (-1 << (ulonglong)(uVar4 & 0x1f) ^ 0xffffffffU)) != 0);
LAB_18001d158:
      if ((int)uVar7 == 0) {
        param_1 = (ulonglong *)0x1;
      }
      puVar1 = (uint7 *)((longlong)param_1 + (uVar8 >> 3));
      uVar8 = (ulonglong)(*puVar1 >> (uVar8 & 7));
      if (1 < (uVar4 & 7)) {
        uVar8 = (ulonglong)*(byte *)((longlong)puVar1 + 7) << (uVar4 - 1 & 7 ^ 0x37) | uVar8;
      }
      auVar14._0_8_ = (double)(uVar8 & 0x7fffffffffffff | uVar6);
      auVar14._8_8_ = 0;
      auVar12 = FUN_180008948(auVar14,uVar4);
      return auVar12;
    }
    auVar12 = FUN_18001d1c8(*param_1,param_1[1]);
  }
  return auVar12;
}

