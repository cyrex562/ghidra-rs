
int FUN_140001e90(int param_1,int param_2)

{
  int iVar1;
  int local_20;
  int local_1c;
  int local_14;
  undefined8 local_10;
  
  local_10 = DAT_140072038 ^ (longlong)register0x00000020 - 8U;
  local_1c = 0;
  local_14 = param_2;
  for (local_20 = 0; local_20 < param_1; local_20 = local_20 + 1) {
    iVar1 = FUN_140001f10(&local_14,local_20);
    local_1c = iVar1 + local_1c;
  }
  if (DAT_140072038 != (local_10 ^ (longlong)register0x00000020 - 8U)) {
    FUN_140012970();
  }
  return local_1c;
}

