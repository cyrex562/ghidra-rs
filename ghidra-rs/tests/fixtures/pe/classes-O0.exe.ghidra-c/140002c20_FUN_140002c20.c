
undefined8 FUN_140002c20(int *param_1,int *param_2)

{
  undefined8 local_18;
  undefined8 local_10;
  
  local_10 = DAT_140072038 ^ (longlong)register0x00000020 - 8U;
  FUN_140002bf0((undefined4 *)&local_18,*param_1 + *param_2,param_1[1] + param_2[1]);
  if (DAT_140072038 != (local_10 ^ (longlong)register0x00000020 - 8U)) {
    FUN_140012970();
  }
  return local_18;
}

