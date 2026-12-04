
ulonglong *
FUN_140009fe0(ulonglong *param_1,ulonglong param_2,ulonglong param_3,ulonglong param_4,
             ushort param_5)

{
  byte bVar1;
  uint uVar2;
  ulonglong uVar3;
  longlong lVar4;
  ulonglong uVar5;
  longlong lVar6;
  ulonglong uVar7;
  ulonglong uVar8;
  ulonglong uVar9;
  ulonglong uVar10;
  undefined1 auVar11 [16];
  undefined1 auVar12 [16];
  
  bVar1 = (byte)*param_1;
  if ((bVar1 & 1) == 0) {
    uVar5 = (ulonglong)(bVar1 >> 1);
  }
  else {
    uVar5 = param_1[1];
  }
  uVar3 = uVar5 - param_2;
  if (uVar5 < param_2) {
                    /* WARNING: Subroutine does not return */
    FUN_140008f90((ulonglong)bVar1,param_2,param_3,param_4);
  }
  uVar10 = param_3;
  if (uVar3 < param_3) {
    uVar10 = uVar3;
  }
  lVar4 = 10;
  if ((bVar1 & 1) != 0) {
    lVar4 = (*param_1 & 0xfffffffffffffffe) - 1;
  }
  if ((uVar10 - uVar5) + lVar4 < param_4) {
    FUN_14000b100(param_1,lVar4,((uVar5 + param_4) - uVar10) - lVar4,uVar5,param_2,uVar10,param_4);
    param_1[1] = (uVar5 + param_4) - uVar10;
    uVar9 = param_1[2];
  }
  else {
    if ((*param_1 & 1) == 0) {
      uVar9 = (longlong)param_1 + 2;
    }
    else {
      uVar9 = param_1[2];
    }
    if (param_3 < uVar3 && param_4 != uVar10) {
      lVar4 = uVar9 + param_2 * 2;
      FUN_14000ff70((undefined8 *)(lVar4 + param_4 * 2),(undefined8 *)(lVar4 + uVar10 * 2),
                    (uVar3 - uVar10) * 2);
    }
    if (param_4 == 0) goto LAB_14000a17e;
  }
  lVar4 = uVar9 + param_2 * 2;
  if (param_4 < 4) {
    lVar6 = lVar4;
    uVar7 = param_4;
  }
  else {
    uVar2 = (uint)param_5;
    if (param_4 < 0x10) {
      uVar3 = 0;
    }
    else {
      uVar3 = param_4 & 0xfffffffffffffff0;
      auVar12 = pshuflw(ZEXT416(uVar2),ZEXT416(uVar2),0);
      auVar11._0_8_ = auVar12._0_8_;
      auVar11._8_4_ = auVar12._0_4_;
      auVar11._12_4_ = auVar12._4_4_;
      lVar6 = uVar9 + param_2 * 2;
      uVar7 = 0;
      do {
        *(undefined1 (*) [16])(lVar6 + uVar7 * 2) = auVar11;
        *(undefined1 (*) [16])(lVar6 + 0x10 + uVar7 * 2) = auVar11;
        uVar7 = uVar7 + 0x10;
      } while (uVar3 != uVar7);
      if (param_4 == uVar3) goto LAB_14000a17e;
      if ((param_4 & 0xc) == 0) {
        lVar6 = lVar4 + uVar3 * 2;
        uVar7 = (ulonglong)((uint)param_4 & 0xf);
        goto LAB_14000a163;
      }
    }
    uVar8 = param_4 & 0xfffffffffffffffc;
    lVar6 = lVar4 + uVar8 * 2;
    uVar7 = (ulonglong)((uint)param_4 & 3);
    auVar12 = pshuflw(ZEXT416(uVar2),ZEXT416(uVar2),0);
    do {
      *(longlong *)(lVar4 + uVar3 * 2) = auVar12._0_8_;
      uVar3 = uVar3 + 4;
    } while (uVar8 != uVar3);
    if (param_4 == uVar8) goto LAB_14000a17e;
  }
LAB_14000a163:
  uVar3 = 0;
  do {
    *(ushort *)(lVar6 + uVar3 * 2) = param_5;
    uVar3 = uVar3 + 1;
  } while (uVar7 != uVar3);
LAB_14000a17e:
  uVar5 = (param_4 - uVar10) + uVar5;
  if ((*param_1 & 1) == 0) {
    *(char *)param_1 = (char)uVar5 * '\x02';
  }
  else {
    param_1[1] = uVar5;
  }
  *(undefined2 *)(uVar9 + uVar5 * 2) = 0;
  return param_1;
}

