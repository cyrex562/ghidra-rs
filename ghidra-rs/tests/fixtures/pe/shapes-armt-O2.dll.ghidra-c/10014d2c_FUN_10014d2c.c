
uint * FUN_10014d2c(undefined8 *param_1,undefined4 param_2,uint param_3,uint param_4,uint param_5,
                   uint param_6,uint param_7,uint param_8,uint param_9,uint param_10)

{
  bool bVar1;
  uint uVar2;
  uint *puVar3;
  uint *puVar4;
  uint uVar5;
  uint *puVar6;
  undefined8 uVar7;
  uint local_48;
  uint uStack_44;
  uint uStack_40;
  uint local_3c;
  uint uStack_38;
  uint uStack_34;
  uint local_30;
  uint uStack_2c;
  
  local_30 = param_9;
  uStack_2c = param_10;
  local_3c = param_6;
  uStack_38 = param_7;
  uStack_34 = param_8;
  local_48 = param_3;
  uStack_44 = param_4;
  uStack_40 = param_5;
  uVar5 = param_6 & 0x7fffffff;
  puVar3 = &uStack_38;
  puVar4 = puVar3;
  if (0x7ffeffff < uVar5 &&
      (uint)(-param_5 < (uint)(-param_4 < (uint)(param_3 == 0))) <= 0x7fff0000 - uVar5)
  goto LAB_10014ea8;
  uVar2 = param_10 & 0x7fffffff;
  bVar1 = -param_9 < (uint)(-param_8 < (uint)(param_7 == 0));
  puVar3 = (uint *)((0x7fff0000 - uVar2) - (uint)!bVar1);
  puVar4 = &local_48;
  if (0x7ffeffff < uVar2 && (uint)bVar1 <= 0x7fff0000 - uVar2) goto LAB_10014ea8;
  if ((int)(param_10 ^ param_6) < 0) {
    puVar3 = &uStack_38;
    puVar4 = &local_48;
    if (-1 < (int)param_6) {
      puVar4 = puVar3;
    }
    goto LAB_10014ea8;
  }
  if (uVar5 < 0x7fff0000 ||
      0x7fff0000 - uVar5 < (uint)(-param_5 < (uint)(-param_4 < (uint)(param_3 == 0)))) {
    uVar2 = param_10 & 0x7fffffff;
    puVar6 = &DAT_100328d8;
    if ((uVar2 < 0x7fff0000 ||
         0x7fff0000 - uVar2 < (uint)(-param_9 < (uint)(-param_8 < (uint)(param_7 == 0)))) &&
       (puVar6 = &DAT_100328e0,
       ((param_7 != 0 || param_3 != 0) || (param_9 != 0 || param_5 != 0)) ||
       ((uVar2 != 0 || uVar5 != 0) || (param_8 != 0 || param_4 != 0)))) {
      if ((int)(param_10 & param_6) < 0) {
        bVar1 = (uint)(param_4 < param_8 || param_8 - param_4 < (uint)(param_3 <= param_7)) <=
                param_9 - param_5;
        if ((int)((param_10 - param_6) - (uint)(param_9 <= param_5 && bVar1)) < 0 ==
            (SBORROW4(param_10,param_6) !=
            SBORROW4(param_10 - param_6,(uint)(param_9 <= param_5 && bVar1)))) goto LAB_10014e6c;
      }
      else {
        bVar1 = (uint)(param_8 < param_4 || param_4 - param_8 < (uint)(param_7 <= param_3)) <=
                param_5 - param_9;
        if ((int)((param_6 - param_10) - (uint)(param_5 <= param_9 && bVar1)) < 0 ==
            (SBORROW4(param_6,param_10) !=
            SBORROW4(param_6 - param_10,(uint)(param_5 <= param_9 && bVar1)))) {
LAB_10014e6c:
          if ((param_3 != param_7 || param_5 != param_9) ||
              (param_4 != param_8 || param_6 != param_10)) {
            puVar6 = &DAT_100328f0;
          }
          goto LAB_10014e8e;
        }
      }
      puVar6 = &DAT_100328e8;
    }
  }
  else {
    puVar6 = &DAT_100328d8;
  }
LAB_10014e8e:
  puVar3 = &uStack_38;
  puVar4 = &local_48;
  if ((~*puVar6 & 0x80000000) + (~puVar6[1] & 1) != 0) {
    puVar4 = puVar3;
  }
LAB_10014ea8:
  uVar7 = *(undefined8 *)(puVar4 + 2);
  *param_1 = *(undefined8 *)puVar4;
  param_1[1] = uVar7;
  return puVar3;
}

