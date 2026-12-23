
void FUN_0041d594(uint *param_1,undefined4 param_2,uint param_3,uint param_4,uint param_5,
                 uint param_6,uint param_7)

{
  undefined4 extraout_r1;
  undefined4 extraout_r1_00;
  uint uVar1;
  uint uVar2;
  uint uVar3;
  uint local_60;
  uint local_5c;
  uint local_58;
  uint uStack_54;
  uint local_50;
  uint local_4c;
  uint local_48;
  uint uStack_44;
  uint local_40;
  uint uStack_3c;
  uint local_38;
  uint uStack_34;
  uint local_30;
  uint uStack_2c;
  
  uVar2 = param_7;
  if ((param_7 & 1) != 0) {
    uVar1 = 0;
    local_5c = 0;
    local_60 = 0;
    uVar3 = 0x3fff0000;
    goto LAB_0041d5d6;
  }
  local_60 = 0;
  local_5c = 0;
  uVar1 = 0;
  uVar3 = 0x3fff0000;
  while (2 < uVar2 + 1) {
    FUN_0041f15c((undefined8 *)&local_48,param_2,param_3,param_4,param_5,param_6,param_3,param_4,
                 param_5,param_6);
    uVar2 = (int)uVar2 / 2;
    param_2 = extraout_r1_00;
    param_3 = local_48;
    param_5 = local_40;
    param_4 = uStack_44;
    param_6 = uStack_3c;
    if ((uVar2 & 1) != 0) {
LAB_0041d5d6:
      FUN_0041f15c((undefined8 *)&local_58,param_2,uVar1,local_5c,local_60,uVar3,param_3,param_4,
                   param_5,param_6);
      local_5c = uStack_54;
      local_60 = local_50;
      param_2 = extraout_r1;
      uVar1 = local_58;
      uVar3 = local_4c;
    }
  }
  if ((int)param_7 < 0) {
    FUN_0041d818(&local_38,param_2,0,0,0,0x3fff0000,uVar1,local_5c,local_60,uVar3);
    local_5c = uStack_34;
    local_60 = local_30;
  }
  else {
    local_38 = uVar1;
    uStack_2c = uVar3;
  }
  *param_1 = local_38;
  param_1[1] = local_5c;
  param_1[2] = local_60;
  param_1[3] = uStack_2c;
  return;
}

