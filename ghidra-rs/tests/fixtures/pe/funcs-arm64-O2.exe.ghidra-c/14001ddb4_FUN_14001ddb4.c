
undefined1  [16] FUN_14001ddb4(ulonglong *param_1,ulonglong param_2)

{
  uint7 *puVar1;
  bool bVar2;
  uint uVar3;
  uint uVar4;
  ulonglong uVar5;
  int iVar6;
  ulonglong uVar7;
  ulonglong uVar8;
  longlong lVar9;
  longlong lVar10;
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
  lVar10 = uVar8 - 1;
  if (lVar10 == 0 || (uVar3 & 0x3fff) == 0) {
    auVar12 = ZEXT816(0);
    if ((uVar3 & 0x3fff) != 0) {
      if (uVar8 == 1) {
        auVar12._0_8_ = (double)(int)*param_1;
        auVar12._8_8_ = 0;
        return auVar12;
      }
      goto LAB_14001de90;
    }
  }
  else {
    if (uVar8 == 2) {
      auVar13._0_8_ = (double)(longlong)*param_1;
      auVar13._8_8_ = 0;
      return auVar13;
    }
    if (uVar8 == 3) {
      auVar12 = FUN_14001df84((ulonglong)(uint)*param_1 |
                              *(longlong *)((longlong)param_1 + 4) << 0x20,
                              *(longlong *)((longlong)param_1 + 4) >> 0x20);
      return auVar12;
    }
    if (uVar8 != 4) {
LAB_14001de90:
      uVar8 = (ulonglong)uVar4 & 0xffff;
      iVar6 = (int)uVar8;
      if (iVar6 == 0) {
        lVar9 = 0;
      }
      else {
        uVar4 = *(int *)((longlong)param_1 + lVar10 * 4) >> 0x1f;
        lVar9 = 0;
        do {
          uVar3 = *(uint *)((longlong)param_1 + lVar10 * 4);
          lVar9 = lVar9 + LZCOUNT(uVar3 ^ uVar4);
          if (uVar3 != uVar4) break;
          bVar2 = lVar10 != 0;
          lVar10 = lVar10 + -1;
        } while (bVar2);
      }
      uVar5 = (uVar8 << 3 | 1) - lVar9;
      uVar8 = 0;
      if (0x37 < uVar5) {
        uVar8 = uVar5 - 0x38;
      }
      uVar5 = uVar8 >> 5;
      uVar4 = (uint)uVar8;
      if (uVar5 != 0) {
        lVar10 = uVar5 << 2;
        puVar11 = param_1;
        do {
          if ((int)*puVar11 != 0) {
            uVar5 = 1;
            goto LAB_14001df20;
          }
          lVar10 = lVar10 + -4;
          puVar11 = (ulonglong *)((longlong)puVar11 + 4);
        } while (lVar10 != 0);
      }
      uVar5 = (ulonglong)
              ((*(uint *)((longlong)param_1 + uVar5 * 4) &
               (-1 << (ulonglong)(uVar4 & 0x1f) ^ 0xffffffffU)) != 0);
LAB_14001df20:
      if (iVar6 == 0) {
        param_1 = (ulonglong *)0x1;
      }
      puVar1 = (uint7 *)((longlong)param_1 + (uVar8 >> 3));
      uVar7 = (ulonglong)(*puVar1 >> (uVar8 & 7));
      if ((uVar8 & 7) != 0) {
        uVar7 = (ulonglong)*(byte *)((longlong)puVar1 + 7) <<
                ((ulonglong)(0x38 - (uVar4 & 7)) & 0x3f) | uVar7;
      }
      auVar14._0_8_ = (double)((longlong)((uVar7 | uVar5) << 8) >> 8);
      auVar14._8_8_ = 0;
      auVar12 = FUN_1400081e8(auVar14,uVar4);
      return auVar12;
    }
    auVar12 = FUN_14001df84(*param_1,param_1[1]);
  }
  return auVar12;
}

