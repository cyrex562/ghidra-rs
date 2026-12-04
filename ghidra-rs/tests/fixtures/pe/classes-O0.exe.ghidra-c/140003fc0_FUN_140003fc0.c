
ulonglong * FUN_140003fc0(ulonglong *param_1,ulonglong *param_2,undefined1 param_3)

{
  ulonglong uVar1;
  ulonglong *local_30;
  undefined1 local_11;
  undefined8 local_10;
  
  local_10 = DAT_140072038 ^ (longlong)register0x00000020 - 8U;
  local_11 = param_3;
  uVar1 = FUN_140003eb0(&local_11,param_1,param_2);
  if ((uVar1 & 1) == 0) {
    local_30 = param_1;
  }
  else {
    local_30 = param_2;
  }
  if (DAT_140072038 != (local_10 ^ (longlong)register0x00000020 - 8U)) {
    FUN_140012970();
  }
  return local_30;
}

