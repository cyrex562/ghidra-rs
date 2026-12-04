
longlong FUN_140003840(longlong *param_1,undefined4 *param_2,undefined8 param_3,undefined8 param_4)

{
  longlong lVar1;
  ulonglong uVar2;
  undefined4 *puVar3;
  longlong local_30;
  undefined1 local_28 [24];
  ulonglong local_10;
  
  local_10 = DAT_140072038 ^ (ulonglong)local_28;
  lVar1 = FUN_140003210(param_1);
  uVar2 = FUN_140003970(param_1,lVar1 + 1,param_3,param_4);
  lVar1 = FUN_140003210(param_1);
  FUN_140003a30(&local_30,uVar2,lVar1,param_1 + 2);
  lVar1 = FUN_140003b00((longlong)&local_30);
  puVar3 = (undefined4 *)FUN_1400035c0(lVar1);
  FUN_140003590(param_1 + 2,puVar3,param_2);
  FUN_140003b20((longlong)&local_30,lVar1 + 4);
  FUN_140003b50(param_1,&local_30);
  lVar1 = param_1[1];
  FUN_140003c70(&local_30);
  if (DAT_140072038 != (local_10 ^ (ulonglong)local_28)) {
    FUN_140012970();
  }
  return lVar1;
}

