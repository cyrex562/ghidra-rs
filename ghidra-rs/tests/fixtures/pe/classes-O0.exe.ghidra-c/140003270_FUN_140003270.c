
void FUN_140003270(undefined8 param_1)

{
  longlong local_18;
  undefined8 local_10;
  
  local_10 = DAT_140072038 ^ (longlong)register0x00000020 - 8U;
  FUN_140004770(&local_18,param_1);
  FUN_1400047a0(&local_18);
  if (DAT_140072038 != (local_10 ^ (longlong)register0x00000020 - 8U)) {
    FUN_140012970();
  }
  return;
}

