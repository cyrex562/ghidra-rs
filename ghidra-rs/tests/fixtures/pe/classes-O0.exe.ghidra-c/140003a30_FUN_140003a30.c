
void FUN_140003a30(longlong *param_1,ulonglong param_2,longlong param_3,undefined8 param_4)

{
  longlong lVar1;
  ulonglong local_30;
  undefined8 local_20;
  ulonglong local_18;
  undefined8 local_10;
  
  local_10 = DAT_140072038 ^ (longlong)register0x00000020 - 8U;
  FUN_140004040(param_1);
  local_30 = param_2;
  if (param_2 != 0) {
    lVar1 = FUN_1400040d0((longlong)param_1);
    FUN_140004080(&local_20,lVar1,param_2,param_4);
    FUN_1400040f0(param_1,local_20);
    local_30 = local_18;
  }
  lVar1 = FUN_140004120(param_1);
  lVar1 = lVar1 + param_3 * 4;
  FUN_140004140((longlong)param_1,lVar1,lVar1);
  FUN_140004170(param_1,local_30);
  if (DAT_140072038 != (local_10 ^ (longlong)register0x00000020 - 8U)) {
    FUN_140012970();
  }
  return;
}

