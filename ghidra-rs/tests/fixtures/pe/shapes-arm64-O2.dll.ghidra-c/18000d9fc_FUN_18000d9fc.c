
void FUN_18000d9fc(ulonglong *param_1,ulonglong *param_2,ulonglong param_3,uint param_4,int param_5)

{
  ulonglong uVar1;
  ushort uVar2;
  ulonglong uVar3;
  ulonglong uVar4;
  uint uVar5;
  uint uVar6;
  undefined1 auVar7 [16];
  undefined1 auVar8 [16];
  ulonglong local_90;
  ushort local_88;
  ulonglong local_80;
  ushort local_78;
  ulonglong local_70;
  ushort local_68;
  
  auVar7 = FUN_18001a868(*param_2,(uint)param_2[1],*param_2,(uint)param_2[1]);
  uVar3 = auVar7._0_8_;
  uVar5 = auVar7._8_4_;
  auVar7 = FUN_18001a868(uVar3,uVar5,*param_2,(uint)param_2[1]);
  uVar4 = auVar7._0_8_;
  auVar8 = FUN_18001a868(uVar3,uVar5,0xbc9b975059fb2000,0x3fce);
  local_80 = auVar8._0_8_;
  local_78 = auVar8._8_2_;
  local_90 = 0xd72175e8d9700000;
  local_88 = 0xbfd6;
  FUN_18001b578(&local_70,&local_90,&local_80);
  auVar8 = FUN_18001a868(uVar3,uVar5,local_70,(uint)local_68);
  local_80 = auVar8._0_8_;
  local_78 = auVar8._8_2_;
  local_88 = 0x3fde;
  local_90 = 0xb09215c8121da800;
  FUN_18001b578(&local_70,&local_90,&local_80);
  auVar8 = FUN_18001a868(uVar3,uVar5,local_70,(uint)local_68);
  local_80 = auVar8._0_8_;
  local_78 = auVar8._8_2_;
  local_88 = 0xbfe5;
  local_90 = 0xd7322b278b656800;
  FUN_18001b578(&local_70,&local_90,&local_80);
  auVar8 = FUN_18001a868(uVar3,uVar5,local_70,(uint)local_68);
  local_80 = auVar8._0_8_;
  local_78 = auVar8._8_2_;
  local_88 = 0x3fec;
  local_90 = 0xb8ef1d2aab07b800;
  FUN_18001b578(&local_70,&local_90,&local_80);
  auVar8 = FUN_18001a868(uVar3,uVar5,local_70,(uint)local_68);
  local_80 = auVar8._0_8_;
  local_78 = auVar8._8_2_;
  local_88 = 0xbff2;
  local_90 = 0xd00d00d00cfc0800;
  FUN_18001b578(&local_70,&local_90,&local_80);
  auVar8 = FUN_18001a868(uVar3,uVar5,local_70,(uint)local_68);
  local_80 = auVar8._0_8_;
  local_78 = auVar8._8_2_;
  local_90 = 0x8888888888888800;
  local_88 = 0x3ff8;
  FUN_18001b578(&local_70,&local_90,&local_80);
  uVar2 = local_68;
  uVar1 = local_70;
  uVar6 = auVar7._8_4_;
  if (param_5 == 0) {
    auVar7 = FUN_18001a868(uVar3,uVar5,local_70,(uint)local_68);
    local_80 = auVar7._0_8_;
    local_78 = auVar7._8_2_;
    local_90 = 0xaaaaaaaaaaaaaaab;
    local_88 = 0xbffc;
    FUN_18001b578(&local_70,&local_90,&local_80);
    auVar7 = FUN_18001a868(uVar4,uVar6,local_70,(uint)local_68);
    local_80 = auVar7._0_8_;
    local_90 = *param_2;
    local_78 = auVar7._8_2_;
    local_88 = (ushort)param_2[1];
  }
  else {
    auVar7 = FUN_18001a868(0x8000000000000000,0x3ffe,param_3,param_4);
    auVar8 = FUN_18001a868(uVar4,uVar6,uVar1,(uint)uVar2);
    local_80 = auVar8._0_8_;
    local_78 = auVar8._8_2_ ^ 0x8000;
    local_88 = auVar7._8_2_;
    local_90 = auVar7._0_8_;
    FUN_18001b578(&local_70,&local_90,&local_80);
    auVar7 = FUN_18001a868(uVar3,uVar5,local_70,(uint)local_68);
    local_90 = auVar7._0_8_;
    local_78 = (ushort)param_4 ^ 0x8000;
    local_88 = auVar7._8_2_;
    local_80 = param_3;
    FUN_18001b578(&local_70,&local_90,&local_80);
    uVar2 = local_68;
    uVar1 = local_70;
    auVar7 = FUN_18001a868(uVar4,uVar6,0xaaaaaaaaaaaaaaab,0xbffc);
    local_80 = auVar7._0_8_;
    local_88 = uVar2;
    local_78 = auVar7._8_2_ ^ 0x8000;
    local_90 = uVar1;
    FUN_18001b578(&local_70,&local_90,&local_80);
    local_90 = *param_2;
    local_78 = local_68 ^ 0x8000;
    local_88 = (ushort)param_2[1];
    local_80 = local_70;
  }
  FUN_18001b578(&local_70,&local_90,&local_80);
  *param_1 = local_70;
  param_1[1] = (ulonglong)local_68;
  return;
}

