
longlong FUN_1400026e0(longlong *param_1,longlong param_2,undefined8 param_3)

{
  undefined8 uVar1;
  longlong *plVar2;
  longlong lVar3;
  __uint64 _Var4;
  longlong lVar5;
  undefined8 uVar6;
  __uint64 local_70;
  longlong *local_68;
  __uint64 local_60;
  longlong local_58;
  longlong *local_50;
  ulonglong local_48;
  undefined8 local_40;
  longlong local_38;
  undefined8 local_30;
  longlong local_28;
  __uint64 local_20;
  longlong local_18;
  longlong local_10;
  
  uVar1 = FUN_140004420(param_1);
  plVar2 = param_1 + 1;
  lVar3 = param_2 - *param_1 >> 2;
  local_60 = *plVar2 - *param_1 >> 2;
  local_68 = param_1;
  _Var4 = FUN_140004c30(param_1);
  if (local_60 == _Var4) {
    FUN_140004870();
  }
  local_48 = local_60 + 1;
  local_70 = FUN_1400041c0(param_1,local_48);
  lVar5 = FUN_140002080(uVar1,&local_70);
  local_58 = lVar5 + 4 + lVar3 * 4;
  local_20 = local_70;
  local_50 = &local_18;
  local_30 = uVar1;
  local_28 = lVar5;
  local_18 = local_58;
  local_10 = local_58;
  local_40 = FUN_1400024d0(param_3);
  uVar6 = FUN_1400024d0(lVar5 + lVar3 * 4);
  FUN_140003090(uVar1,uVar6,local_40);
  *local_50 = lVar5 + lVar3 * 4;
  if (param_2 == *plVar2) {
    FUN_140002f00(*param_1,*plVar2,lVar5,uVar1);
  }
  else {
    FUN_140002f00(*param_1,param_2,lVar5,uVar1);
    *local_50 = lVar5;
    FUN_140002f00(param_2,*plVar2,lVar5 + 4 + lVar3 * 4,uVar1);
  }
  local_28 = 0;
  FUN_140004250(param_1,lVar5,local_48,local_70);
  local_38 = lVar5 + lVar3 * 4;
  FUN_140003b40(&local_30);
  return local_38;
}

