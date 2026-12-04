
void FUN_14000cc40(ulonglong *param_1,ulonglong param_2,uint param_3)

{
  byte bVar1;
  ulonglong uVar2;
  longlong lVar3;
  ulonglong uVar4;
  ulonglong uVar5;
  ulonglong uVar6;
  ulonglong uVar7;
  longlong lVar8;
  ulonglong uVar9;
  undefined1 auVar10 [16];
  undefined1 auVar11 [16];
  
  bVar1 = (byte)*param_1;
  uVar2 = (ulonglong)(bVar1 >> 1);
  if ((bVar1 & 1) != 0) {
    uVar2 = param_1[1];
  }
  uVar5 = param_2 - uVar2;
  if (param_2 < uVar2 || uVar5 == 0) {
    if ((bVar1 & 1) == 0) {
      *(char *)param_1 = (char)param_2 * '\x02';
      uVar2 = (longlong)param_1 + 2;
    }
    else {
      uVar2 = param_1[2];
      param_1[1] = param_2;
    }
    *(undefined2 *)(uVar2 + param_2 * 2) = 0;
    return;
  }
  uVar2 = *param_1;
  lVar3 = 10;
  if ((bVar1 & 1) != 0) {
    lVar3 = (uVar2 & 0xfffffffffffffffe) - 1;
  }
  bVar1 = (byte)uVar2;
  uVar6 = param_1[1];
  if ((uVar2 & 1) == 0) {
    uVar6 = (ulonglong)((uint)(uVar2 >> 1) & 0x7f);
  }
  if (lVar3 - uVar6 < uVar5) {
    FUN_14000db10(param_1,lVar3,(uVar5 - lVar3) + uVar6,uVar6,uVar6,0,0);
    param_1[1] = uVar6;
    bVar1 = (byte)*param_1;
  }
  if ((bVar1 & 1) == 0) {
    uVar2 = (longlong)param_1 + 2;
  }
  else {
    uVar2 = param_1[2];
  }
  lVar3 = uVar2 + uVar6 * 2;
  if (uVar5 < 4) {
    lVar8 = lVar3;
    uVar9 = uVar5;
  }
  else {
    if (uVar5 < 0x10) {
      uVar4 = 0;
    }
    else {
      uVar4 = uVar5 & 0xfffffffffffffff0;
      auVar11 = pshuflw(ZEXT416(param_3),ZEXT416(param_3),0);
      auVar10._0_8_ = auVar11._0_8_;
      auVar10._8_4_ = auVar11._0_4_;
      auVar10._12_4_ = auVar11._4_4_;
      lVar8 = uVar2 + uVar6 * 2;
      uVar9 = 0;
      do {
        *(undefined1 (*) [16])(lVar8 + uVar9 * 2) = auVar10;
        *(undefined1 (*) [16])(lVar8 + 0x10 + uVar9 * 2) = auVar10;
        uVar9 = uVar9 + 0x10;
      } while (uVar4 != uVar9);
      if (uVar5 == uVar4) goto LAB_14000cdbe;
      if ((uVar5 & 0xc) == 0) {
        lVar8 = lVar3 + uVar4 * 2;
        uVar9 = (ulonglong)((uint)uVar5 & 0xf);
        goto LAB_14000cda4;
      }
    }
    uVar7 = uVar5 & 0xfffffffffffffffc;
    lVar8 = lVar3 + uVar7 * 2;
    uVar9 = (ulonglong)((uint)uVar5 & 3);
    auVar11 = pshuflw(ZEXT416(param_3),ZEXT416(param_3),0);
    do {
      *(longlong *)(lVar3 + uVar4 * 2) = auVar11._0_8_;
      uVar4 = uVar4 + 4;
    } while (uVar7 != uVar4);
    if (uVar5 == uVar7) goto LAB_14000cdbe;
  }
LAB_14000cda4:
  uVar4 = 0;
  do {
    *(short *)(lVar8 + uVar4 * 2) = (short)param_3;
    uVar4 = uVar4 + 1;
  } while (uVar9 != uVar4);
LAB_14000cdbe:
  uVar6 = uVar6 + uVar5;
  if ((*param_1 & 1) == 0) {
    *(char *)param_1 = (char)uVar6 * '\x02';
  }
  else {
    param_1[1] = uVar6;
  }
  *(undefined2 *)(uVar2 + uVar6 * 2) = 0;
  return;
}

