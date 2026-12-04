
longlong FUN_1400032e0(longlong param_1,undefined8 param_2,undefined8 param_3,undefined8 param_4)

{
  longlong lVar1;
  ulonglong *local_48;
  undefined8 local_40;
  longlong local_38;
  undefined8 local_30;
  longlong local_28;
  ulonglong *local_20;
  ulonglong local_18;
  undefined8 local_10;
  
  local_10 = DAT_140072038 ^ (longlong)register0x00000020 - 8U;
  local_18 = *(ulonglong *)(param_1 + 8);
  local_20 = &local_18;
  local_48 = &local_18;
  local_40 = param_2;
  local_38 = param_1;
  local_30 = param_2;
  local_28 = param_1;
  FUN_1400033a0(local_18 < *(ulonglong *)(param_1 + 0x10),&local_30,&local_48,param_4);
  *(ulonglong *)(param_1 + 8) = local_18;
  lVar1 = local_18 - 4;
  if (DAT_140072038 != (local_10 ^ (longlong)register0x00000020 - 8U)) {
    FUN_140012970();
  }
  return lVar1;
}

