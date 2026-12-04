
uint FUN_140001060(uint param_1,undefined8 param_2,undefined8 param_3,undefined *param_4)

{
  uint uVar1;
  int iVar2;
  int iVar3;
  int iVar4;
  int iVar5;
  int iVar6;
  int iVar7;
  int iVar8;
  uint uVar9;
  ulonglong uVar10;
  undefined8 uVar11;
  ulonglong uVar12;
  int local_98;
  int local_94;
  int local_90;
  int local_8c;
  int local_88;
  uint local_84;
  undefined8 local_80;
  uint local_78;
  undefined8 local_68;
  uint local_60;
  uint local_5c;
  ulonglong local_58 [3];
  int local_40;
  uint local_3c;
  undefined8 local_38 [5];
  ulonglong local_10;
  
  local_84 = param_1;
  local_80 = param_2;
  FUN_140004f40();
  local_10 = DAT_140072038 ^ (ulonglong)&local_98;
  local_5c = 0;
  local_60 = local_84;
  local_68 = local_80;
  local_3c = local_84;
  local_40 = local_84 + 10;
  FUN_1400012b0(&local_3c,&local_40);
  uVar12 = (ulonglong)(local_60 + 1);
  FUN_140002130(local_38,local_60,local_60 + 1);
  uVar10 = (ulonglong)local_60;
  FUN_1400012f0(local_58,local_60,uVar12,param_4);
  local_88 = FUN_1400013d0(local_60,uVar10,uVar12,param_4);
  local_8c = FUN_140001610(local_60,uVar10,uVar12,param_4);
  local_94 = local_88 + local_8c;
  local_90 = FUN_1400017c0(local_60);
  iVar2 = local_94 + local_90;
  local_98 = FUN_1400018b0(local_60);
  iVar2 = iVar2 + local_98;
  iVar3 = FUN_140001920(local_60);
  iVar4 = FUN_140001970(local_60,uVar10,uVar12,param_4);
  iVar5 = FUN_140001a50(local_60 + 3,uVar10,uVar12,param_4);
  iVar6 = FUN_140001b10(local_60,uVar10,uVar12,param_4);
  iVar7 = FUN_140001c30(local_60,uVar10,uVar12,param_4);
  iVar8 = FUN_1400021b0((longlong)local_38);
  iVar2 = (iVar2 + iVar3 + iVar4 + iVar5 + iVar6 + iVar7 + iVar8 + local_3c) - local_40;
  uVar10 = FUN_1400021f0((byte *)local_58);
  local_78 = iVar2 + (int)uVar10;
  uVar11 = FUN_140002240((undefined1 *)local_58);
  uVar1 = local_78;
  uVar9 = FUN_140002260();
  FUN_140005670("%s total=%d live=%d\n",uVar11,(ulonglong)uVar1,(ulonglong)uVar9);
  local_5c = local_78 & 0x7f;
  FUN_140009460((byte *)local_58);
  FUN_140002270(local_38);
  uVar1 = local_5c;
  if (DAT_140072038 != (local_10 ^ (ulonglong)&local_98)) {
    FUN_140012970();
  }
  return uVar1;
}

