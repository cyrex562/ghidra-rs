
undefined4
FUN_10021240(uint param_1,uint param_2,uint param_3,uint param_4,uint param_5,uint param_6,
            uint param_7,uint param_8)

{
  bool bVar1;
  undefined4 uVar2;
  uint uVar3;
  uint uVar4;
  undefined4 *puVar5;
  
  uVar4 = param_4 & 0x7fffffff;
  puVar5 = &DAT_100328d8;
  if (0x7ffeffff < uVar4 &&
      (uint)(-param_3 < (uint)(-param_2 < (uint)(param_1 == 0))) <= 0x7fff0000 - uVar4)
  goto LAB_10021308;
  uVar3 = param_8 & 0x7fffffff;
  if ((0x7ffeffff < uVar3 &&
       (uint)(-param_7 < (uint)(-param_6 < (uint)(param_5 == 0))) <= 0x7fff0000 - uVar3) ||
     (puVar5 = &DAT_100328e0,
     ((uVar4 == 0 && uVar3 == 0) && (param_6 == 0 && param_2 == 0)) &&
     ((param_5 == 0 && param_1 == 0) && (param_7 == 0 && param_3 == 0)))) goto LAB_10021308;
  if ((int)(param_8 & param_4) < 0) {
    bVar1 = (uint)(param_2 < param_6 || param_6 - param_2 < (uint)(param_1 <= param_5)) <=
            param_7 - param_3;
    if ((int)((param_8 - param_4) - (uint)(param_7 <= param_3 && bVar1)) < 0 ==
        (SBORROW4(param_8,param_4) !=
        SBORROW4(param_8 - param_4,(uint)(param_7 <= param_3 && bVar1)))) goto LAB_100212e6;
  }
  else {
    bVar1 = (uint)(param_6 < param_2 || param_2 - param_6 < (uint)(param_5 <= param_1)) <=
            param_3 - param_7;
    if ((int)((param_4 - param_8) - (uint)(param_3 <= param_7 && bVar1)) < 0 ==
        (SBORROW4(param_4,param_8) !=
        SBORROW4(param_4 - param_8,(uint)(param_3 <= param_7 && bVar1)))) {
LAB_100212e6:
      if ((param_1 != param_5 || param_3 != param_7) || (param_2 != param_6 || param_4 != param_8))
      {
        puVar5 = &DAT_100328f0;
      }
      goto LAB_10021308;
    }
  }
  puVar5 = &DAT_100328e8;
LAB_10021308:
  uVar2 = *puVar5;
  if ((puVar5[1] & 1) == 0) {
    uVar2 = 0xffffffff;
  }
  return uVar2;
}

