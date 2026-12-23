
void FUN_1001d4b6(uint *param_1,undefined4 param_2,uint param_3,uint param_4,uint param_5,
                 undefined4 param_6,uint param_7)

{
  undefined4 extraout_r1;
  undefined4 extraout_r1_00;
  uint uVar1;
  uint uVar2;
  undefined4 uVar3;
  uint uVar4;
  undefined4 uVar5;
  uint local_60;
  uint local_5c;
  uint local_58;
  uint local_54;
  uint local_50;
  undefined4 local_4c;
  uint local_48;
  uint uStack_44;
  uint uStack_40;
  undefined4 local_3c;
  uint local_38;
  uint uStack_34;
  ushort local_30;
  
  uVar3 = 0;
  uVar4 = param_5 & 0xffff;
  uVar1 = param_7;
  if ((param_7 & 1) != 0) {
    uVar2 = 0x3fff;
    uVar5 = 0;
    local_60 = 0;
    local_5c = 0x80000000;
    goto LAB_1001d506;
  }
  local_5c = 0x80000000;
  local_60 = 0;
  uVar5 = 0;
  uVar2 = 0x3fff;
  while (2 < uVar1 + 1) {
    FUN_1001f6aa(&local_48,param_2,param_3,param_4,uVar4,uVar3,param_3,param_4,uVar4);
    uVar1 = (int)uVar1 / 2;
    param_2 = extraout_r1_00;
    param_3 = local_48;
    param_4 = uStack_44;
    uVar3 = local_3c;
    uVar4 = uStack_40;
    if ((uVar1 & 1) != 0) {
LAB_1001d506:
      FUN_1001f6aa(&local_58,param_2,local_60,local_5c,uVar2,uVar5,param_3,param_4,uVar4);
      local_60 = local_58;
      local_5c = local_54;
      param_2 = extraout_r1;
      uVar5 = local_4c;
      uVar2 = local_50;
    }
  }
  if ((int)param_7 < 0) {
    FUN_1001e12c(&local_38,0x3fff,0,0x80000000,0x3fff,0,local_60,local_5c,uVar2);
    uVar2 = (uint)local_30;
    local_5c = uStack_34;
    local_60 = local_38;
  }
  *param_1 = local_60;
  param_1[1] = local_5c;
  *(short *)(param_1 + 2) = (short)uVar2;
  return;
}

