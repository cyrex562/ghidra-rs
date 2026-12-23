
void FUN_00416a00(uint *param_1,uint *param_2,uint *param_3)

{
  uint uVar1;
  uint uVar2;
  uint uVar3;
  uint uVar4;
  uint uVar5;
  uint uVar6;
  uint uVar7;
  uint uVar8;
  undefined8 local_78;
  undefined8 local_70;
  uint local_68;
  uint uStack_64;
  uint local_60;
  uint uStack_5c;
  uint local_58;
  uint uStack_54;
  uint local_50;
  uint uStack_4c;
  
  local_68 = *param_3;
  uStack_64 = param_3[1];
  local_60 = param_3[2];
  uStack_5c = param_3[3];
  local_78 = *(undefined8 *)param_2;
  local_70 = *(undefined8 *)(param_2 + 2);
  FUN_004201e0(&local_58,(uint *)&local_78,&local_68);
  uVar7 = uStack_4c;
  uVar5 = local_50;
  uVar3 = uStack_54;
  uVar1 = local_58;
  local_68 = *param_2;
  uStack_64 = param_2[1];
  local_60 = param_2[2];
  uStack_5c = param_2[3] ^ 0x80000000;
  FUN_004201e0(&local_58,(uint *)&local_78,&local_68);
  uVar6 = local_50;
  uVar4 = uStack_54;
  uVar2 = local_58;
  uVar8 = uStack_4c ^ 0x80000000;
  local_68 = local_58;
  uStack_64 = uStack_54;
  local_60 = local_50;
  uStack_5c = uVar8;
  FUN_004201e0(&local_58,(uint *)&local_78,&local_68);
  uStack_5c = uStack_4c ^ 0x80000000;
  local_78 = *(undefined8 *)param_2;
  local_70 = *(undefined8 *)(param_2 + 2);
  local_68 = local_58;
  uStack_64 = uStack_54;
  local_60 = local_50;
  FUN_004201e0(&local_58,(uint *)&local_78,&local_68);
  local_78 = *(undefined8 *)param_3;
  local_70 = *(undefined8 *)(param_3 + 2);
  uStack_64 = uVar4;
  local_68 = uVar2;
  local_60 = uVar6;
  uStack_5c = uVar8;
  FUN_004201e0(&local_58,(uint *)&local_78,&local_68);
  local_68 = local_58;
  uStack_64 = uStack_54;
  local_60 = local_50;
  uStack_5c = uStack_4c;
  FUN_004201e0(&local_58,(uint *)&local_78,&local_68);
  *param_1 = uVar1;
  param_1[1] = uVar3;
  param_1[4] = local_58;
  param_1[5] = uStack_54;
  param_1[6] = local_50;
  param_1[7] = uStack_4c;
  param_1[2] = uVar5;
  param_1[3] = uVar7;
  return;
}

