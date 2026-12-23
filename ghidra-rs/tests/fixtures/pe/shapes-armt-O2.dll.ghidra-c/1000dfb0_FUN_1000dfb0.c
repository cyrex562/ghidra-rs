
undefined1 * FUN_1000dfb0(uint *param_1,undefined4 param_2,uint param_3,uint param_4,uint param_5)

{
  uint uVar1;
  undefined1 *puVar2;
  uint uVar3;
  uint uVar4;
  bool bVar5;
  undefined1 local_84 [4];
  uint local_80;
  uint uStack_7c;
  uint local_78;
  undefined4 local_74;
  uint local_70;
  undefined4 uStack_6c;
  ushort local_68;
  uint local_60;
  uint uStack_5c;
  ushort local_58;
  uint local_50;
  uint uStack_4c;
  uint uStack_48;
  undefined4 local_44;
  uint local_40;
  uint local_3c;
  ushort local_38;
  uint local_30;
  uint local_2c;
  ushort local_28;
  
  local_38 = (ushort)param_5;
  local_78 = CONCAT22(local_78._2_2_,local_38);
  uVar3 = local_78;
  uVar1 = param_5 & 0x7fff;
  local_80 = param_3;
  uStack_7c = param_4;
  local_40 = param_3;
  local_3c = param_4;
  if (uVar1 == 0x7fff) {
    local_28 = local_38 ^ 0x8000;
    local_30 = param_3;
    local_2c = param_4;
    puVar2 = (undefined1 *)FUN_1002068c((undefined8 *)&local_60,&local_40,&local_30);
LAB_1000dff6:
    uVar3 = (uint)local_58;
    goto LAB_1000e14e;
  }
  uVar4 = param_3 ^ 0x2168c235 | param_4 ^ 0xc90fdaa2;
  bVar5 = uVar4 == 0;
  if (bVar5) {
    uVar4 = 0x3ffe;
  }
  if ((!bVar5 || uVar1 != uVar4) &&
     (uVar1 < 0x3fff &&
      (uint)(0xc90fdaa2 < param_4 || param_4 + 0x36f0255e < (uint)(0x2168c234 < param_3)) <=
      uVar1 - 0x3ffe)) {
    if (uVar1 < 0x3fdf) {
      if (uVar1 == 0) {
        FUN_1001f6aa(&local_30,0,param_3,param_4,local_78,local_74,0,0x80000000,0x3f87);
      }
      else {
        local_2c = 0x80000000;
        local_30 = 0;
        local_28 = 0x4077;
        FUN_1002068c((undefined8 *)&local_60,&local_40,&local_30);
        local_70 = local_60;
        uStack_6c = uStack_5c;
        local_68 = local_58;
      }
      puVar2 = local_84;
      local_60 = param_3;
      uStack_5c = param_4;
      goto LAB_1000e14e;
    }
    puVar2 = (undefined1 *)FUN_1000ce8e(&local_60,&local_80,0,0,0,0,0);
    goto LAB_1000dff6;
  }
  uVar3 = FUN_10007d90(&local_80,&local_60);
  switch(uVar3 & 3) {
  case 0:
    puVar2 = (undefined1 *)FUN_1000ce8e(&local_30,&local_60,local_50,uStack_4c,uStack_48,local_44,1)
    ;
    break;
  case 1:
    puVar2 = (undefined1 *)FUN_1000cab0(&local_30,&local_60,local_50,uStack_4c,uStack_48);
    break;
  case 2:
    FUN_1000ce8e(&local_30,&local_60,local_50,uStack_4c,uStack_48,local_44,1);
    goto LAB_1000e0d6;
  case 3:
    FUN_1000cab0(&local_30,&local_60,local_50,uStack_4c,uStack_48);
LAB_1000e0d6:
    puVar2 = (undefined1 *)(uint)local_28;
    uVar3 = (uint)puVar2 ^ 0x8000;
    local_60 = local_30;
    uStack_5c = local_2c;
    goto LAB_1000e14e;
  }
  uVar3 = (uint)local_28;
  local_60 = local_30;
  uStack_5c = local_2c;
LAB_1000e14e:
  *param_1 = local_60;
  param_1[1] = uStack_5c;
  *(short *)(param_1 + 2) = (short)uVar3;
  return puVar2;
}

