
int FUN_140001bf0(int param_1)

{
  ulonglong uVar1;
  int *piVar2;
  int local_38;
  int local_34;
  int local_30;
  int local_2c;
  ulonglong local_28;
  longlong local_20 [4];
  
  FUN_1400033f0(local_20);
  for (local_38 = 0; local_38 < param_1 + 4; local_38 = local_38 + 1) {
    local_30 = local_38 * 5;
    FUN_140004e70(local_20,&local_30);
  }
  local_34 = 0;
  local_28 = 0;
  while( true ) {
    uVar1 = FUN_140004ed0(local_20);
    if (uVar1 <= local_28) break;
    piVar2 = (int *)FUN_140003c70(local_20,local_28);
    local_34 = local_34 + *piVar2;
    local_28 = local_28 + 1;
  }
  local_2c = local_34;
  FUN_1400039e0(local_20);
  return local_2c;
}

