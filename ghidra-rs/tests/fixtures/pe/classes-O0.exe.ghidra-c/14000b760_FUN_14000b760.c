
void FUN_14000b760(ulonglong *param_1,ulonglong param_2,undefined8 param_3,undefined8 param_4)

{
  ulonglong uVar1;
  ulonglong uVar2;
  ulonglong uVar3;
  ulonglong uVar4;
  uint uVar5;
  ulonglong uVar6;
  undefined1 auVar7 [16];
  undefined1 auVar8 [16];
  
  uVar5 = (uint)param_3;
  if (0x7ffffffffffffff5 < param_2) {
                    /* WARNING: Subroutine does not return */
    FUN_14000cec0(param_1,param_2,param_3,param_4);
  }
  if (param_2 < 0xb) {
    *(char *)param_1 = (char)param_2 * '\x02';
    uVar4 = (longlong)param_1 + 2;
    if (param_2 == 0) goto LAB_14000b87d;
  }
  else {
    uVar4 = (param_2 & 0x7ffffffffffffffc) + 4;
    uVar2 = 0xe;
    if (uVar4 != 0xc) {
      uVar2 = uVar4;
    }
    uVar4 = FUN_140007640(uVar2 * 2,param_2,param_3,param_4);
    *param_1 = uVar2 | 1;
    param_1[1] = param_2;
    param_1[2] = uVar4;
  }
  uVar2 = uVar4;
  uVar3 = param_2;
  if (3 < param_2) {
    if (param_2 < 0x10) {
      uVar1 = 0;
    }
    else {
      uVar1 = param_2 & 0x7ffffffffffffff0;
      auVar8 = pshuflw(ZEXT416(uVar5),ZEXT416(uVar5),0);
      auVar7._0_8_ = auVar8._0_8_;
      auVar7._8_4_ = auVar8._0_4_;
      auVar7._12_4_ = auVar8._4_4_;
      uVar2 = 0;
      do {
        *(undefined1 (*) [16])(uVar4 + uVar2 * 2) = auVar7;
        *(undefined1 (*) [16])(uVar4 + 0x10 + uVar2 * 2) = auVar7;
        uVar2 = uVar2 + 0x10;
      } while (uVar1 != uVar2);
      if (param_2 == uVar1) goto LAB_14000b87d;
      if ((param_2 & 0xc) == 0) {
        uVar2 = uVar4 + uVar1 * 2;
        uVar3 = (ulonglong)((uint)param_2 & 0xf);
        goto LAB_14000b863;
      }
    }
    uVar6 = param_2 & 0x7ffffffffffffffc;
    uVar2 = uVar4 + uVar6 * 2;
    uVar3 = (ulonglong)((uint)param_2 & 3);
    auVar8 = pshuflw(ZEXT416(uVar5),ZEXT416(uVar5),0);
    do {
      *(longlong *)(uVar4 + uVar1 * 2) = auVar8._0_8_;
      uVar1 = uVar1 + 4;
    } while (uVar6 != uVar1);
    if (param_2 == uVar6) goto LAB_14000b87d;
  }
LAB_14000b863:
  uVar1 = 0;
  do {
    *(short *)(uVar2 + uVar1 * 2) = (short)param_3;
    uVar1 = uVar1 + 1;
  } while (uVar3 != uVar1);
LAB_14000b87d:
  *(undefined2 *)(uVar4 + param_2 * 2) = 0;
  return;
}

