
undefined1  [16] FUN_14001c874(ulonglong *param_1,ulonglong param_2)

{
  uint6 *puVar1;
  bool bVar2;
  uint uVar3;
  ulonglong uVar4;
  uint uVar5;
  ulonglong uVar6;
  longlong lVar7;
  ulonglong uVar8;
  longlong lVar9;
  int *piVar10;
  ulonglong *puVar11;
  ulonglong uVar12;
  ulonglong uVar13;
  undefined1 auVar14 [16];
  undefined1 local_40 [16];
  undefined1 local_30 [16];
  
  uVar5 = 1;
  if ((param_2 != 0) &&
     (uVar3 = 1 << (ulonglong)
                   (0x20U - (int)LZCOUNT(((uint)param_2 + 7 >> 3 & 0x3fff) - 1 & 0xffff) & 0x1f),
     uVar5 = uVar3 & 0x1ffff, (uVar3 & 0x1fff0) != 0)) {
    uVar5 = 0x10;
  }
  uVar3 = (uint)param_2 >> 3 & 0x1fff;
  if ((param_2 & 7) != 0) {
    uVar3 = uVar3 + 1;
  }
  uVar5 = (uVar3 + uVar5) - 1 & -uVar5;
  uVar3 = uVar5 >> 2;
  uVar4 = (ulonglong)uVar3 & 0x3fff;
  auVar14._8_8_ = uVar4;
  auVar14._0_8_ = uVar4;
  if (uVar4 - 1 == 0 || (uVar3 & 0x3fff) == 0) {
    if ((uVar3 & 0x3fff) == 0) {
      return auVar14;
    }
    if (uVar4 != 1) {
LAB_14001c958:
      uVar6 = (ulonglong)uVar5 & 0xffff;
      if ((int)uVar6 == 0) {
        uVar4 = 0;
        if (0x72 < uVar6 * 8) {
          uVar4 = uVar6 * 8 - 0x73;
        }
      }
      else {
        piVar10 = (int *)(uVar6 + (longlong)param_1);
        lVar9 = 0;
        lVar7 = uVar4 - 1;
        do {
          piVar10 = piVar10 + -1;
          lVar9 = lVar9 + LZCOUNT(*piVar10);
          if (*piVar10 != 0) break;
          bVar2 = lVar7 != 0;
          lVar7 = lVar7 + -1;
        } while (bVar2);
        uVar8 = uVar6 * 8 - lVar9;
        uVar4 = 0;
        if (0x72 < uVar8) {
          uVar4 = uVar8 - 0x73;
        }
      }
      uVar8 = uVar4 >> 5;
      uVar5 = (uint)uVar4;
      if (uVar8 != 0) {
        lVar9 = uVar8 << 2;
        puVar11 = param_1;
        do {
          if ((int)*puVar11 != 0) {
            uVar8 = 1;
            goto LAB_14001c9f0;
          }
          lVar9 = lVar9 + -4;
          puVar11 = (ulonglong *)((longlong)puVar11 + 4);
        } while (lVar9 != 0);
      }
      uVar8 = (ulonglong)
              ((*(uint *)((longlong)param_1 + uVar8 * 4) &
               (-1 << (ulonglong)(uVar5 & 0x1f) ^ 0xffffffffU)) != 0);
LAB_14001c9f0:
      if ((int)uVar6 == 0) {
        param_1 = (ulonglong *)0x1;
      }
      puVar1 = (uint6 *)((longlong)param_1 + (uVar4 >> 3));
      uVar12 = (ulonglong)(*(uint *)((longlong)puVar1 + 6) >> 0x10) |
               (ulonglong)*(uint *)((longlong)puVar1 + 10) << 0x10 |
               (ulonglong)*(byte *)((longlong)puVar1 + 0xe) << 0x30;
      uVar13 = uVar4 & 7;
      uVar6 = uVar12 >> uVar13;
      if (5 < (uVar5 & 7)) {
        uVar6 = (ulonglong)*(byte *)((longlong)puVar1 + 0xf) <<
                ((ulonglong)(0x73 - (uVar5 + 3 & 7)) & 0x3f) | uVar6;
      }
      local_40 = FUN_14001ca98((uVar12 << 1) << ((ulonglong)~(uint)uVar13 & 0x3f) |
                               ((ulonglong)*puVar1 |
                               (ulonglong)*(uint *)((longlong)puVar1 + 6) << 0x30) >> uVar13 | uVar8
                               ,uVar6 & 0x7ffffffffffff);
      FUN_14000a3c4((ulonglong *)local_30,(ulonglong *)local_40,uVar4 & 0xffffffff);
      return local_30;
    }
    auVar14 = FUN_14001cbf0((uint)*param_1);
  }
  else if (uVar4 == 2) {
    auVar14 = FUN_14001cb90(*param_1);
  }
  else {
    if (uVar4 == 3) {
      uVar6 = *(ulonglong *)((longlong)param_1 + 4) >> 0x20;
      uVar4 = (ulonglong)(uint)*param_1 | *(ulonglong *)((longlong)param_1 + 4) << 0x20;
    }
    else {
      if (uVar4 != 4) goto LAB_14001c958;
      uVar4 = *param_1;
      uVar6 = param_1[1];
    }
    auVar14 = FUN_14001ca98(uVar4,uVar6);
  }
  return auVar14;
}

