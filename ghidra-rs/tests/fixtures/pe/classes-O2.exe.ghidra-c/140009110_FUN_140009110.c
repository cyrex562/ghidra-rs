
ulonglong * FUN_140009110(ulonglong *param_1,ulonglong param_2,uint param_3)

{
  ulonglong uVar1;
  ulonglong uVar2;
  ulonglong uVar3;
  ulonglong uVar4;
  ulonglong uVar5;
  undefined1 auVar6 [16];
  undefined1 auVar7 [16];
  
  uVar3 = *param_1;
  uVar1 = 10;
  if ((*param_1 & 1) != 0) {
    uVar1 = (uVar3 & 0xfffffffffffffffe) - 1;
  }
  if (param_2 < uVar1 || param_2 - uVar1 == 0) {
    if ((uVar3 & 1) == 0) {
      uVar1 = (longlong)param_1 + 2;
      if (param_2 == 0) goto LAB_140009163;
      goto LAB_1400091bf;
    }
    uVar1 = param_1[2];
    if (param_2 != 0) goto LAB_1400091bf;
LAB_140009163:
    if ((uVar3 & 1) == 0) goto LAB_14000916d;
  }
  else {
    if ((uVar3 & 1) == 0) {
      uVar3 = (ulonglong)((uint)(uVar3 >> 1) & 0x7f);
    }
    else {
      uVar3 = param_1[1];
    }
    FUN_14000b100(param_1,uVar1,param_2 - uVar1,uVar3,0,uVar3,0);
    param_1[1] = 0;
    if ((*param_1 & 1) == 0) {
      uVar1 = (longlong)param_1 + 2;
    }
    else {
      uVar1 = param_1[2];
    }
LAB_1400091bf:
    uVar3 = uVar1;
    uVar4 = param_2;
    if (param_2 < 4) {
LAB_140009243:
      uVar2 = 0;
      do {
        *(short *)(uVar3 + uVar2 * 2) = (short)param_3;
        uVar2 = uVar2 + 1;
      } while (uVar4 != uVar2);
    }
    else if (param_2 < 0x10) {
      uVar2 = 0;
LAB_14000920f:
      uVar5 = param_2 & 0xfffffffffffffffc;
      uVar3 = uVar1 + uVar5 * 2;
      uVar4 = (ulonglong)((uint)param_2 & 3);
      auVar7 = pshuflw(ZEXT416(param_3),ZEXT416(param_3),0);
      do {
        *(longlong *)(uVar1 + uVar2 * 2) = auVar7._0_8_;
        uVar2 = uVar2 + 4;
      } while (uVar5 != uVar2);
      if (param_2 != uVar5) goto LAB_140009243;
    }
    else {
      uVar2 = param_2 & 0xfffffffffffffff0;
      auVar7 = pshuflw(ZEXT416(param_3),ZEXT416(param_3),0);
      auVar6._0_8_ = auVar7._0_8_;
      auVar6._8_4_ = auVar7._0_4_;
      auVar6._12_4_ = auVar7._4_4_;
      uVar3 = 0;
      do {
        *(undefined1 (*) [16])(uVar1 + uVar3 * 2) = auVar6;
        *(undefined1 (*) [16])(uVar1 + 0x10 + uVar3 * 2) = auVar6;
        uVar3 = uVar3 + 0x10;
      } while (uVar2 != uVar3);
      if (param_2 != uVar2) {
        if ((param_2 & 0xc) == 0) {
          uVar3 = uVar1 + uVar2 * 2;
          uVar4 = (ulonglong)((uint)param_2 & 0xf);
          goto LAB_140009243;
        }
        goto LAB_14000920f;
      }
    }
    if ((*param_1 & 1) == 0) {
LAB_14000916d:
      *(char *)param_1 = (char)param_2 * '\x02';
      goto LAB_14000926f;
    }
  }
  param_1[1] = param_2;
LAB_14000926f:
  *(undefined2 *)(uVar1 + param_2 * 2) = 0;
  return param_1;
}

