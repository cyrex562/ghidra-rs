
int FUN_1400013d0(int param_1,undefined8 param_2,undefined8 param_3,undefined8 param_4)

{
  int iVar1;
  int iVar2;
  int iVar3;
  int iVar4;
  longlong *plVar5;
  undefined8 *puVar6;
  undefined8 uVar7;
  ulonglong uVar8;
  undefined8 uVar9;
  int local_48;
  int local_44;
  int local_40;
  undefined1 local_38 [12];
  int local_2c;
  longlong *local_28 [3];
  ulonglong local_10;
  
  local_10 = DAT_140072038 ^ (ulonglong)local_38;
  local_2c = param_1;
  plVar5 = (longlong *)FUN_140007640(0x18,param_2,param_3,param_4);
  uVar8 = (ulonglong)(local_2c + 2U);
  uVar7 = 10;
  uVar9 = 3;
  FUN_1400022a0(plVar5,10,local_2c + 2U,3);
  local_28[0] = plVar5;
  plVar5 = (longlong *)FUN_140007640(0x18,uVar7,uVar8,uVar9);
  uVar8 = (ulonglong)(local_2c + 1U);
  uVar7 = 0xb;
  FUN_140002780(plVar5,0xb,local_2c + 1U);
  local_28[1] = plVar5;
  puVar6 = (undefined8 *)FUN_140007640(0x10,uVar7,uVar8,uVar9);
  FUN_1400022f0(puVar6,0xc,local_2c);
  local_28[2] = puVar6;
  local_40 = 0;
  for (local_44 = 0; local_44 < 3; local_44 = local_44 + 1) {
    iVar1 = (**(code **)(*local_28[local_44] + 0x10))();
    iVar2 = (**(code **)(*local_28[local_44] + 0x18))();
    iVar3 = FUN_140001d50(local_28[local_44]);
    local_40 = iVar1 + iVar2 + iVar3 + local_40;
  }
  iVar1 = FUN_140001e60(local_28[1]);
  FUN_1400027d0((longlong)local_28[0],local_2c);
  iVar2 = (**(code **)(*local_28[0] + 0x10))();
  iVar3 = FUN_140002260();
  for (local_48 = 0; local_48 < 3; local_48 = local_48 + 1) {
    if (local_28[local_48] != (longlong *)0x0) {
      (**(code **)(*local_28[local_48] + 8))();
    }
  }
  iVar4 = FUN_140002260();
  if (DAT_140072038 != (local_10 ^ (ulonglong)local_38)) {
    FUN_140012970();
  }
  return iVar2 + iVar3 + iVar1 + local_40 + iVar4;
}

