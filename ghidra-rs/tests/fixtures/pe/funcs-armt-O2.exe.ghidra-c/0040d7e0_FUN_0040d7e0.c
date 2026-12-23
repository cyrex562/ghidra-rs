
undefined1 *
FUN_0040d7e0(uint *param_1,undefined4 param_2,uint param_3,uint param_4,uint param_5,uint param_6)

{
  uint uVar1;
  undefined1 *puVar2;
  uint uVar3;
  uint *puVar4;
  undefined1 local_8c [4];
  uint local_88;
  uint uStack_84;
  uint uStack_80;
  uint local_7c;
  undefined8 local_78;
  undefined8 uStack_70;
  undefined8 local_68;
  undefined8 local_60;
  uint local_58;
  uint uStack_54;
  uint uStack_50;
  uint local_4c;
  uint local_48;
  uint local_44;
  uint local_40;
  uint local_3c;
  uint local_38 [2];
  undefined8 local_30;
  
  uStack_80 = param_5;
  uVar1 = (param_6 & 0x7fffffff) >> 0x10;
  local_7c = param_6;
  local_88 = param_3;
  uStack_84 = param_4;
  local_48 = param_3;
  local_44 = param_4;
  if (uVar1 == 0x7fff) {
    local_40 = param_5;
    local_38[1] = param_4;
    local_38[0] = param_3;
    local_30 = CONCAT44(param_6,param_5) ^ 0x8000000000000000;
    local_3c = param_6;
    puVar2 = (undefined1 *)FUN_0041fa50((uint *)&local_68,&local_48,local_38);
LAB_0040d81c:
    goto LAB_0040d9c2;
  }
  uVar3 = param_6 & 0x7fffffff;
  if (uVar3 < 0x7fff0000 ||
      0x7fff0000 - uVar3 < (uint)(-param_5 < (uint)(-param_4 < (uint)(param_3 == 0)))) {
    if (uVar3 < 0x3ffe9220 &&
        (uint)(0xb54442d1 < param_5 ||
              param_5 + 0x4abbbd2f <
              (uint)(0x8469898c < param_4 || param_4 + 0x7b967674 < (uint)(0xc51701b7 < param_3)))
        <= uVar3 + 0xc0016de1) {
      puVar4 = &DAT_004329b0;
    }
    else {
      puVar4 = &DAT_004329b8;
      if ((uVar3 == 0x3ffe921f && param_4 == 0x8469898c) &&
          (param_3 == 0xc51701b8 && param_5 == 0xb54442d1)) {
        puVar4 = &DAT_004329a8;
      }
    }
  }
  else {
    puVar4 = &DAT_004329a0;
  }
  if ((~*puVar4 & 0x80000000) + (~puVar4[1] & 1) == 0) {
    if (uVar1 < 0x3fc7) {
      if (uVar1 == 0) {
        FUN_0041e9cc((undefined8 *)local_38,0,param_3,param_4,param_5,param_6,0,0,0,0x3f870000);
      }
      else {
        local_38[0] = 0;
        local_38[1] = 0;
        local_30 = 0x4077000000000000;
        local_40 = param_5;
        local_3c = param_6;
        FUN_0041fa50((uint *)&local_68,&local_48,local_38);
        local_78 = local_68;
        uStack_70 = local_60;
      }
      puVar2 = local_8c;
      local_60._4_4_ = param_6;
      local_60._0_4_ = param_5;
      local_68._4_4_ = param_4;
      local_68._0_4_ = param_3;
      goto LAB_0040d9c2;
    }
    puVar2 = (undefined1 *)FUN_0040cd20((uint *)&local_68,&local_88,0,0,0,0,0);
    goto LAB_0040d81c;
  }
  uVar1 = FUN_004066a0(&local_88,(uint *)&local_68);
  switch(uVar1 & 3) {
  case 0:
    puVar2 = (undefined1 *)
             FUN_0040cd20(local_38,(uint *)&local_68,local_58,uStack_54,uStack_50,local_4c,1);
    break;
  case 1:
    puVar2 = (undefined1 *)
             FUN_0040c030(local_38,(uint *)&local_68,local_58,uStack_54,uStack_50,local_4c);
    break;
  case 2:
    FUN_0040cd20(local_38,(uint *)&local_68,local_58,uStack_54,uStack_50,local_4c,1);
    goto LAB_0040d96e;
  case 3:
    FUN_0040c030(local_38,(uint *)&local_68,local_58,uStack_54,uStack_50,local_4c);
LAB_0040d96e:
    puVar2 = local_30._4_4_;
    local_30._4_4_ = (undefined1 *)((uint)local_30._4_4_ ^ 0x80000000);
    goto LAB_0040d98a;
  }
LAB_0040d98a:
  local_60._4_4_ = (uint)local_30._4_4_;
  local_60._0_4_ = (uint)local_30;
  local_68._4_4_ = local_38[1];
  local_68._0_4_ = local_38[0];
LAB_0040d9c2:
  *param_1 = (uint)local_68;
  param_1[1] = local_68._4_4_;
  param_1[2] = (uint)local_60;
  param_1[3] = local_60._4_4_;
  return puVar2;
}

