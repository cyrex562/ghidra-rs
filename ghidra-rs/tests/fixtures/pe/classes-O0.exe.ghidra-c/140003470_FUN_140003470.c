
void FUN_140003470(longlong param_1,undefined4 *param_2)

{
  undefined4 *puVar1;
  longlong local_28;
  longlong local_20;
  undefined8 local_10;
  
  local_10 = DAT_140072038 ^ (longlong)register0x00000020 - 8U;
  FUN_140003530(&local_28,param_1,1);
  puVar1 = (undefined4 *)FUN_1400035c0(local_20);
  FUN_140003590(param_1 + 0x10,puVar1,param_2);
  local_20 = local_20 + 4;
  FUN_1400035e0(&local_28);
  if (DAT_140072038 != (local_10 ^ (longlong)register0x00000020 - 8U)) {
    FUN_140012970();
  }
  return;
}

