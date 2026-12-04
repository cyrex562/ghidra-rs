
int FUN_140001610(int param_1,undefined8 param_2,undefined8 param_3,undefined8 param_4)

{
  int iVar1;
  int iVar2;
  int iVar3;
  int iVar4;
  int iVar5;
  longlong lVar6;
  uint local_4c;
  int local_48;
  ulonglong local_30;
  undefined1 local_28 [8];
  ulonglong local_20 [2];
  ulonglong local_10;
  
  local_10 = DAT_140072038 ^ (ulonglong)local_28;
  FUN_1400028c0(local_20,8,param_3,param_4);
  FUN_140002920(&local_30,4,param_3,param_4);
  for (local_48 = 0; local_48 < param_1 + 5; local_48 = local_48 + 1) {
    FUN_140002980(local_20,local_48 * 3);
  }
  for (local_4c = 0; (int)local_4c < 6; local_4c = local_4c + 1) {
    FUN_1400029e0(&local_30,(ulonglong)local_4c << 0x21);
  }
  iVar1 = FUN_140002a40((longlong *)local_20);
  iVar2 = FUN_140002a40((longlong *)local_20);
  iVar3 = FUN_140002a90((longlong *)local_20);
  iVar4 = FUN_140002af0((longlong)local_20);
  lVar6 = FUN_140002b10((longlong *)&local_30);
  iVar5 = FUN_140002b70((longlong)&local_30);
  FUN_140002b90(&local_30);
  FUN_140002bc0(local_20);
  if (DAT_140072038 != (local_10 ^ (ulonglong)local_28)) {
    FUN_140012970();
  }
  return iVar3 + iVar1 + iVar2 + iVar4 + (int)((ulonglong)lVar6 >> 0x20) + iVar5;
}

