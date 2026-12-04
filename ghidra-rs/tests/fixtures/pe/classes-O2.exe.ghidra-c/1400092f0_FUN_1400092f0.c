
void FUN_1400092f0(ulonglong *param_1,ulonglong param_2,uint param_3)

{
  byte bVar1;
  ulonglong uVar2;
  ulonglong uVar3;
  ulonglong uVar4;
  ulonglong uVar5;
  longlong lVar6;
  ulonglong uVar7;
  longlong lVar8;
  undefined1 auVar9 [16];
  undefined1 auVar10 [16];
  
  if (param_2 == 0) {
    return;
  }
  uVar4 = *param_1;
  lVar6 = 10;
  if ((*param_1 & 1) != 0) {
    lVar6 = (uVar4 & 0xfffffffffffffffe) - 1;
  }
  bVar1 = (byte)uVar4;
  if ((uVar4 & 1) == 0) {
    uVar4 = (ulonglong)((uint)uVar4 >> 1 & 0x7f);
  }
  else {
    uVar4 = param_1[1];
  }
  if (lVar6 - uVar4 < param_2) {
    FUN_14000b100(param_1,lVar6,(param_2 - lVar6) + uVar4,uVar4,uVar4,0,0);
    param_1[1] = uVar4;
    bVar1 = (byte)*param_1;
  }
  if ((bVar1 & 1) == 0) {
    uVar2 = (longlong)param_1 + 2;
  }
  else {
    uVar2 = param_1[2];
  }
  lVar6 = uVar2 + uVar4 * 2;
  if (param_2 < 4) {
    uVar5 = param_2;
    lVar8 = lVar6;
  }
  else {
    if (param_2 < 0x10) {
      uVar7 = 0;
    }
    else {
      uVar7 = param_2 & 0xfffffffffffffff0;
      auVar10 = pshuflw(ZEXT416(param_3),ZEXT416(param_3),0);
      auVar9._0_8_ = auVar10._0_8_;
      auVar9._8_4_ = auVar10._0_4_;
      auVar9._12_4_ = auVar10._4_4_;
      lVar8 = uVar2 + uVar4 * 2;
      uVar5 = 0;
      do {
        *(undefined1 (*) [16])(lVar8 + uVar5 * 2) = auVar9;
        *(undefined1 (*) [16])(lVar8 + 0x10 + uVar5 * 2) = auVar9;
        uVar5 = uVar5 + 0x10;
      } while (uVar7 != uVar5);
      if (param_2 == uVar7) goto LAB_14000944e;
      if ((param_2 & 0xc) == 0) {
        lVar8 = lVar6 + uVar7 * 2;
        uVar5 = (ulonglong)((uint)param_2 & 0xf);
        goto LAB_140009434;
      }
    }
    uVar3 = param_2 & 0xfffffffffffffffc;
    lVar8 = lVar6 + uVar3 * 2;
    uVar5 = (ulonglong)((uint)param_2 & 3);
    auVar10 = pshuflw(ZEXT416(param_3),ZEXT416(param_3),0);
    do {
      *(longlong *)(lVar6 + uVar7 * 2) = auVar10._0_8_;
      uVar7 = uVar7 + 4;
    } while (uVar3 != uVar7);
    if (param_2 == uVar3) goto LAB_14000944e;
  }
LAB_140009434:
  uVar7 = 0;
  do {
    *(short *)(lVar8 + uVar7 * 2) = (short)param_3;
    uVar7 = uVar7 + 1;
  } while (uVar5 != uVar7);
LAB_14000944e:
  uVar4 = uVar4 + param_2;
  if ((*param_1 & 1) == 0) {
    *(char *)param_1 = (char)uVar4 * '\x02';
  }
  else {
    param_1[1] = uVar4;
  }
  *(undefined2 *)(uVar2 + uVar4 * 2) = 0;
  return;
}

