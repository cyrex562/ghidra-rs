
void FUN_00418650(undefined8 *param_1,undefined4 param_2,uint param_3,uint param_4,uint param_5,
                 uint param_6,int param_7,uint param_8)

{
  int iVar1;
  uint uVar2;
  undefined4 uVar3;
  undefined4 uVar4;
  undefined4 uVar5;
  undefined4 uVar6;
  undefined4 uVar7;
  undefined4 uVar8;
  uint uVar9;
  undefined8 local_88;
  undefined8 uStack_80;
  uint local_78 [4];
  undefined8 local_68;
  undefined8 uStack_60;
  uint local_58;
  undefined4 local_54;
  undefined4 local_50;
  undefined4 local_4c;
  undefined8 local_48;
  undefined8 uStack_40;
  uint local_38;
  uint uStack_34;
  uint local_30;
  undefined4 uStack_2c;
  
  iVar1 = param_7 * 0x20;
  uVar9 = *(uint *)(&DAT_00433210 + iVar1);
  uVar6 = *(undefined4 *)(&DAT_00433214 + iVar1);
  local_48 = *(undefined8 *)(&DAT_00433210 + iVar1);
  uVar2 = *(uint *)(&DAT_00433200 + param_7 * 0x20);
  uVar4 = *(undefined4 *)(&DAT_0043320c + iVar1);
  uVar5 = *(undefined4 *)(&DAT_00433208 + iVar1);
  uVar3 = *(undefined4 *)(&DAT_00433204 + iVar1);
  uVar7 = *(undefined4 *)(&DAT_00433218 + iVar1);
  uVar8 = *(undefined4 *)(&DAT_0043321c + iVar1);
  uStack_40 = *(undefined8 *)(&DAT_00433218 + iVar1);
  local_58 = uVar2;
  local_54 = uVar3;
  local_50 = uVar5;
  local_4c = uVar4;
  FUN_004201e0(&local_38,&local_58,(uint *)&local_48);
  FUN_0041f15c(&local_88,uStack_2c,local_38,uStack_34,local_30,uStack_2c,param_3,param_4,param_5,
               param_6);
  local_48 = local_88;
  uStack_40 = uStack_80;
  local_58 = uVar9;
  local_54 = uVar6;
  local_50 = uVar7;
  local_4c = uVar8;
  FUN_004201e0(&local_38,&local_58,(uint *)&local_48);
  local_58 = uVar2;
  local_54 = uVar3;
  local_50 = uVar5;
  local_4c = uVar4;
  FUN_004201e0(&local_38,&local_58,(uint *)&local_48);
  FUN_00409008((uint *)&local_68,local_78,param_8);
  *param_1 = local_68;
  param_1[1] = uStack_60;
  return;
}

