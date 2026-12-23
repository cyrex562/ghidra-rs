
undefined4 FUN_004217c2(uint param_1,uint param_2,uint param_3,uint param_4)

{
  undefined4 uVar1;
  uint uVar2;
  uint uVar3;
  undefined4 *puVar4;
  
  puVar4 = &DAT_00433a28;
  uVar2 = param_2 & 0x7fffffff;
  if (((0x7fefffff < uVar2 && (uint)(param_1 == 0) <= 0x7ff00000 - uVar2) ||
      (uVar3 = param_4 & 0x7fffffff,
      0x7fefffff < uVar3 && (uint)(param_3 == 0) <= 0x7ff00000 - uVar3)) ||
     (puVar4 = &DAT_00433a30, (uVar2 == 0 && uVar3 == 0) && (param_3 == 0 && param_1 == 0)))
  goto LAB_0042183c;
  if ((int)(param_4 & param_2) < 0) {
    if ((int)((param_4 - param_2) - (uint)(param_3 < param_1)) < 0 ==
        (SBORROW4(param_4,param_2) != SBORROW4(param_4 - param_2,(uint)(param_3 < param_1))))
    goto LAB_00421828;
  }
  else if ((int)((param_2 - param_4) - (uint)(param_1 < param_3)) < 0 ==
           (SBORROW4(param_2,param_4) != SBORROW4(param_2 - param_4,(uint)(param_1 < param_3)))) {
LAB_00421828:
    if (param_3 != param_1 || param_2 != param_4) {
      puVar4 = &DAT_00433a40;
    }
    goto LAB_0042183c;
  }
  puVar4 = &DAT_00433a38;
LAB_0042183c:
  uVar1 = *puVar4;
  if ((puVar4[1] & 1) == 0) {
    uVar1 = 0xffffffff;
  }
  return uVar1;
}

