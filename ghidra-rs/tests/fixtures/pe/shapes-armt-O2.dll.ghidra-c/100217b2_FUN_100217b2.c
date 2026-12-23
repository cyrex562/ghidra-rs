
undefined4 FUN_100217b2(uint param_1,uint param_2,uint param_3,undefined4 param_4,uint param_5)

{
  uint uVar1;
  undefined4 uVar2;
  uint uVar3;
  undefined4 *puVar4;
  
  puVar4 = &DAT_100328d8;
  uVar3 = param_1 & 0x7fffffff;
  uVar1 = uVar3;
  if (uVar3 < 0x7f800001) {
    uVar1 = param_2 & 0x7fffffff;
    param_3 = uVar1;
    param_5 = param_2;
  }
  if ((0x7f800000 < uVar1) || (puVar4 = &DAT_100328e0, param_3 == 0 && uVar3 == 0))
  goto LAB_100217dc;
  if ((int)(param_5 & param_1) < 0) {
    if ((int)param_1 <= (int)param_5) goto LAB_1002180e;
  }
  else if ((int)param_5 <= (int)param_1) {
LAB_1002180e:
    if (param_1 != param_5) {
      puVar4 = &DAT_100328f0;
    }
    goto LAB_100217dc;
  }
  puVar4 = &DAT_100328e8;
LAB_100217dc:
  uVar2 = *puVar4;
  if ((puVar4[1] & 1) == 0) {
    uVar2 = 1;
  }
  return uVar2;
}

