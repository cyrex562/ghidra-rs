
ulonglong * FUN_140009ab0(ulonglong *param_1,ulonglong param_2,ulonglong param_3,undefined8 param_4)

{
  undefined8 *puVar1;
  byte bVar2;
  ulonglong uVar3;
  longlong lVar4;
  longlong lVar5;
  ulonglong uVar6;
  ulonglong uVar7;
  ulonglong uVar8;
  ulonglong uVar9;
  uint uVar10;
  undefined1 auVar11 [16];
  undefined1 auVar12 [16];
  
  bVar2 = (byte)*param_1;
  if ((bVar2 & 1) == 0) {
    uVar6 = (ulonglong)(bVar2 >> 1);
  }
  else {
    uVar6 = param_1[1];
  }
  if (uVar6 < param_2) {
                    /* WARNING: Subroutine does not return */
    FUN_140008f90(param_1,param_2,param_3,param_4);
  }
  if (param_3 == 0) {
    return param_1;
  }
  lVar4 = 10;
  if ((bVar2 & 1) != 0) {
    lVar4 = (*param_1 & 0xfffffffffffffffe) - 1;
  }
  if (lVar4 - uVar6 < param_3) {
    FUN_14000b100(param_1,lVar4,(uVar6 + param_3) - lVar4,uVar6,param_2,0,param_3);
    param_1[1] = uVar6 + param_3;
    uVar9 = param_1[2];
  }
  else {
    if ((*param_1 & 1) == 0) {
      uVar9 = (longlong)param_1 + 2;
    }
    else {
      uVar9 = param_1[2];
    }
    if (uVar6 - param_2 != 0) {
      puVar1 = (undefined8 *)(uVar9 + param_2 * 2);
      FUN_14000ff70((undefined8 *)((longlong)puVar1 + param_3 * 2),puVar1,(uVar6 - param_2) * 2);
    }
  }
  lVar4 = uVar9 + param_2 * 2;
  if (param_3 < 4) {
    lVar5 = lVar4;
    uVar7 = param_3;
  }
  else {
    uVar10 = (uint)param_4;
    if (param_3 < 0x10) {
      uVar3 = 0;
    }
    else {
      uVar3 = param_3 & 0xfffffffffffffff0;
      auVar12 = pshuflw(ZEXT416(uVar10),ZEXT416(uVar10),0);
      auVar11._0_8_ = auVar12._0_8_;
      auVar11._8_4_ = auVar12._0_4_;
      auVar11._12_4_ = auVar12._4_4_;
      lVar5 = uVar9 + param_2 * 2;
      uVar7 = 0;
      do {
        *(undefined1 (*) [16])(lVar5 + uVar7 * 2) = auVar11;
        *(undefined1 (*) [16])(lVar5 + 0x10 + uVar7 * 2) = auVar11;
        uVar7 = uVar7 + 0x10;
      } while (uVar3 != uVar7);
      if (param_3 == uVar3) goto LAB_140009c1e;
      if ((param_3 & 0xc) == 0) {
        lVar5 = lVar4 + uVar3 * 2;
        uVar7 = (ulonglong)((uint)param_3 & 0xf);
        goto LAB_140009c03;
      }
    }
    uVar8 = param_3 & 0xfffffffffffffffc;
    lVar5 = lVar4 + uVar8 * 2;
    uVar7 = (ulonglong)((uint)param_3 & 3);
    auVar12 = pshuflw(ZEXT416(uVar10),ZEXT416(uVar10),0);
    do {
      *(longlong *)(lVar4 + uVar3 * 2) = auVar12._0_8_;
      uVar3 = uVar3 + 4;
    } while (uVar8 != uVar3);
    if (param_3 == uVar8) goto LAB_140009c1e;
  }
LAB_140009c03:
  uVar3 = 0;
  do {
    *(short *)(lVar5 + uVar3 * 2) = (short)param_4;
    uVar3 = uVar3 + 1;
  } while (uVar7 != uVar3);
LAB_140009c1e:
  uVar6 = uVar6 + param_3;
  if ((*param_1 & 1) == 0) {
    *(char *)param_1 = (char)uVar6 * '\x02';
  }
  else {
    param_1[1] = uVar6;
  }
  *(undefined2 *)(uVar9 + uVar6 * 2) = 0;
  return param_1;
}

