
undefined1  [16] FUN_14001d34c(ulonglong *param_1,ulonglong param_2)

{
  uint6 *puVar1;
  bool bVar2;
  uint uVar3;
  ulonglong uVar4;
  uint uVar5;
  int iVar6;
  ulonglong uVar7;
  longlong lVar8;
  longlong lVar9;
  ulonglong *puVar10;
  ulonglong uVar11;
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
  lVar9 = uVar4 - 1;
  if (lVar9 == 0 || (uVar3 & 0x3fff) == 0) {
    if ((uVar3 & 0x3fff) == 0) {
      return auVar14;
    }
    if (uVar4 != 1) {
LAB_14001d430:
      uVar4 = (ulonglong)uVar5 & 0xffff;
      iVar6 = (int)uVar4;
      if (iVar6 == 0) {
        lVar8 = 0;
      }
      else {
        uVar5 = *(int *)((longlong)param_1 + lVar9 * 4) >> 0x1f;
        lVar8 = 0;
        do {
          uVar3 = *(uint *)((longlong)param_1 + lVar9 * 4);
          lVar8 = lVar8 + LZCOUNT(uVar3 ^ uVar5);
          if (uVar3 != uVar5) break;
          bVar2 = lVar9 != 0;
          lVar9 = lVar9 + -1;
        } while (bVar2);
      }
      uVar7 = (uVar4 << 3 | 1) - lVar8;
      uVar4 = 0;
      if (0x73 < uVar7) {
        uVar4 = uVar7 - 0x74;
      }
      uVar7 = uVar4 >> 5;
      uVar5 = (uint)uVar4;
      if (uVar7 != 0) {
        lVar9 = uVar7 << 2;
        puVar10 = param_1;
        do {
          if ((int)*puVar10 != 0) {
            uVar7 = 1;
            goto LAB_14001d4c0;
          }
          lVar9 = lVar9 + -4;
          puVar10 = (ulonglong *)((longlong)puVar10 + 4);
        } while (lVar9 != 0);
      }
      uVar7 = (ulonglong)
              ((*(uint *)((longlong)param_1 + uVar7 * 4) &
               (-1 << (ulonglong)(uVar5 & 0x1f) ^ 0xffffffffU)) != 0);
LAB_14001d4c0:
      if (iVar6 == 0) {
        param_1 = (ulonglong *)0x1;
      }
      puVar1 = (uint6 *)((longlong)param_1 + (uVar4 >> 3));
      uVar11 = (ulonglong)(*(uint *)((longlong)puVar1 + 6) >> 0x10) |
               (ulonglong)*(uint *)((longlong)puVar1 + 10) << 0x10 |
               (ulonglong)*(byte *)((longlong)puVar1 + 0xe) << 0x30;
      uVar13 = uVar4 & 7;
      uVar12 = uVar11 >> uVar13;
      if (4 < (uVar5 & 7)) {
        uVar12 = (ulonglong)*(byte *)((longlong)puVar1 + 0xf) << (0x74 - (uVar5 & 3) & 0x3f) |
                 uVar12;
      }
      local_40 = FUN_14001d568((uVar11 << 1) << ((ulonglong)~(uint)uVar13 & 0x3f) |
                               ((ulonglong)*puVar1 |
                               (ulonglong)*(uint *)((longlong)puVar1 + 6) << 0x30) >> uVar13 | uVar7
                               ,(longlong)(uVar12 << 0xc) >> 0xc);
      FUN_140009a54((ulonglong *)local_30,(ulonglong *)local_40,uVar4 & 0xffffffff);
      return local_30;
    }
    auVar14 = FUN_14001d6e8((uint)*param_1);
  }
  else if (uVar4 == 2) {
    auVar14 = FUN_14001d678(*param_1);
  }
  else {
    if (uVar4 == 3) {
      uVar4 = (ulonglong)(uint)*param_1 | *(longlong *)((longlong)param_1 + 4) << 0x20;
      uVar7 = *(longlong *)((longlong)param_1 + 4) >> 0x20;
    }
    else {
      if (uVar4 != 4) goto LAB_14001d430;
      uVar4 = *param_1;
      uVar7 = param_1[1];
    }
    auVar14 = FUN_14001d568(uVar4,uVar7);
  }
  return auVar14;
}

