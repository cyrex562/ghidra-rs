
int FUN_1400015b0(int param_1,undefined8 param_2,undefined8 param_3,undefined8 param_4)

{
  undefined8 local_res10;
  undefined8 local_res18;
  undefined8 local_res20;
  int local_24;
  int local_20;
  int *local_18;
  undefined1 local_10 [8];
  
  local_20 = 0;
  local_18 = (int *)&local_res10;
  for (local_24 = 0; local_24 < param_1; local_24 = local_24 + 1) {
    local_20 = *local_18 + local_20;
    local_18 = local_18 + 2;
  }
  if (DAT_140037090 != (DAT_140037090 ^ (ulonglong)(local_10 + 8) ^ (ulonglong)(local_10 + 8))) {
    local_res10 = param_2;
    local_res18 = param_3;
    local_res20 = param_4;
    FUN_140003ae0();
  }
  return local_20;
}

