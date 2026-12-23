
void FUN_0040c5b0(uint param_1,uint param_2,uint param_3,undefined4 param_4,uint *param_5,
                 uint *param_6)

{
  ushort uVar1;
  uint uVar2;
  uint uVar3;
  bool bVar4;
  uint local_78;
  uint uStack_74;
  uint local_70;
  undefined4 local_6c;
  uint local_68;
  uint uStack_64;
  ushort local_60;
  uint local_58;
  uint uStack_54;
  uint local_50;
  undefined4 uStack_4c;
  uint local_48;
  uint local_44;
  ushort local_40;
  uint local_38;
  uint uStack_34;
  ushort local_30;
  
  uVar2 = param_3 & 0x7fff;
  uVar1 = (ushort)param_3;
  local_70 = CONCAT22(local_70._2_2_,uVar1);
  local_78 = param_1;
  uStack_74 = param_2;
  if (uVar2 == 0x7fff) {
    local_30 = uVar1 ^ 0x8000;
    local_48 = param_1;
    local_44 = param_2;
    local_40 = uVar1;
    local_38 = param_1;
    uStack_34 = param_2;
    FUN_0042084c((undefined8 *)&local_68,&local_48,&local_38);
    local_38 = local_68;
    uStack_34 = uStack_64;
    local_30 = local_60;
  }
  else {
    uVar3 = param_1 ^ 0x2168c235 | param_2 ^ 0xc90fdaa2;
    bVar4 = uVar3 == 0;
    if (bVar4) {
      uVar3 = 0x3ffe;
    }
    if ((bVar4 && uVar2 == uVar3) ||
       (0x3ffe < uVar2 ||
        uVar2 - 0x3ffe <
        (uint)(0xc90fdaa2 < param_2 || param_2 + 0x36f0255e < (uint)(0x2168c234 < param_1)))) {
      uVar2 = FUN_00407f50(&local_78,&local_68);
      FUN_0040d04e(&local_48,&local_68,local_58,uStack_54,local_50,uStack_4c,1);
      FUN_0040cc70(&local_38,&local_68,local_58,uStack_54,local_50);
      local_68 = local_48;
      uStack_64 = local_44;
      switch(uVar2 & 3) {
      case 0:
        local_68 = local_38;
        uStack_64 = uStack_34;
        local_38 = local_48;
        uStack_34 = local_44;
        local_60 = local_30;
        local_30 = local_40;
        break;
      case 1:
        local_60 = local_40 ^ 0x8000;
        break;
      case 2:
        local_60 = local_30 ^ 0x8000;
        local_68 = local_38;
        uStack_64 = uStack_34;
        local_38 = local_48;
        uStack_34 = local_44;
        local_30 = local_40 ^ 0x8000;
        break;
      case 3:
        local_60 = local_40;
        local_30 = local_30 ^ 0x8000;
      }
    }
    else {
      if (uVar2 < 0x3fbf) {
        if (uVar2 == 0) {
          FUN_0041f86a(&local_68,param_2,param_1,param_2,local_70,local_6c,0,0x80000000,0x3f87);
        }
        local_44 = 0x80000000;
        local_48 = 0;
        local_40 = 0x3fff;
        local_38 = param_1;
        uStack_34 = param_2;
        local_30 = uVar1;
        FUN_0042084c((undefined8 *)&local_68,&local_48,&local_38);
        local_30 = uVar1;
      }
      else {
        FUN_0040d04e(&local_38,&local_78,0,0,0,0,0);
        FUN_0040cc70(&local_68,&local_78,0,0,0);
        param_1 = local_38;
        param_2 = uStack_34;
      }
      local_38 = param_1;
      uStack_34 = param_2;
    }
  }
  *(ushort *)(param_5 + 2) = local_30;
  *param_5 = local_38;
  param_5[1] = uStack_34;
  *param_6 = local_68;
  param_6[1] = uStack_64;
  *(ushort *)(param_6 + 2) = local_60;
  return;
}

