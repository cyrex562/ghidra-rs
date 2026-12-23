
void FUN_10019ba0(uint *param_1,undefined4 param_2,uint param_3,uint param_4,uint param_5)

{
  uint uVar1;
  uint uVar2;
  bool bVar3;
  uint local_68;
  uint uStack_64;
  ushort local_60;
  uint local_58;
  uint uStack_54;
  ushort local_50;
  uint local_48;
  uint uStack_44;
  uint uStack_40;
  undefined4 local_3c;
  uint local_38;
  uint local_34;
  ushort local_30;
  uint local_28;
  uint uStack_24;
  ushort local_20;
  
  local_60 = (ushort)param_5;
  uVar1 = param_5 & 0x7fff;
  local_68 = param_3;
  uStack_64 = param_4;
  if (uVar1 == 0x7fff) {
    local_20 = local_60 ^ 0x8000;
    local_38 = param_3;
    local_34 = param_4;
    local_30 = local_60;
LAB_10019bdc:
    local_28 = param_3;
    uStack_24 = param_4;
    FUN_1002068c((undefined8 *)&local_58,&local_38,&local_28);
    goto LAB_10019cca;
  }
  uVar2 = param_4 ^ 0xc90fdaa2 | param_3 ^ 0x2168c235;
  bVar3 = uVar2 == 0;
  if (bVar3) {
    uVar2 = 0x3ffe;
  }
  if ((!bVar3 || uVar1 != uVar2) &&
     (uVar1 < 0x3fff &&
      (uint)(0xc90fdaa2 < param_4 || param_4 + 0x36f0255e < (uint)(0x2168c234 < param_3)) <=
      uVar1 - 0x3ffe)) {
    if (0x3fbe < uVar1) {
      FUN_1000cab0(&local_58,&local_68,0,0,0);
      goto LAB_10019cca;
    }
    local_34 = 0x80000000;
    local_38 = 0;
    local_30 = 0x3fff;
    local_20 = local_60;
    goto LAB_10019bdc;
  }
  uVar1 = FUN_10007d90(&local_68,&local_58);
  switch(uVar1 & 3) {
  case 0:
    FUN_1000cab0(&local_28,&local_58,local_48,uStack_44,uStack_40);
    break;
  case 1:
    FUN_1000ce8e(&local_28,&local_58,local_48,uStack_44,uStack_40,local_3c,1);
    goto LAB_10019cb8;
  case 2:
    FUN_1000cab0(&local_28,&local_58,local_48,uStack_44,uStack_40);
LAB_10019cb8:
    local_50 = local_20 ^ 0x8000;
    goto LAB_10019cc6;
  case 3:
    FUN_1000ce8e(&local_28,&local_58,local_48,uStack_44,uStack_40,local_3c,1);
  }
  local_50 = local_20;
LAB_10019cc6:
  local_58 = local_28;
  uStack_54 = uStack_24;
LAB_10019cca:
  *param_1 = local_58;
  param_1[1] = uStack_54;
  *(ushort *)(param_1 + 2) = local_50;
  return;
}

