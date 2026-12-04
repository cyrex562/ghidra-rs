
int FUN_140001c30(int param_1,undefined8 param_2,undefined8 param_3,undefined8 param_4)

{
  ulonglong uVar1;
  int *piVar2;
  ulonglong local_50;
  int local_48;
  int local_34;
  int local_2c;
  longlong local_28 [3];
  ulonglong local_10;
  
  local_10 = DAT_140072038 ^ (ulonglong)(local_28 + 4);
  FUN_1400031b0(local_28);
  for (local_34 = 0; local_34 < param_1 + 4; local_34 = local_34 + 1) {
    local_2c = local_34 * 5;
    FUN_1400031e0((longlong)local_28,&local_2c,param_3,param_4);
  }
  local_48 = 0;
  for (local_50 = 0; uVar1 = FUN_140003210(local_28), local_50 < uVar1; local_50 = local_50 + 1) {
    piVar2 = (int *)FUN_140003240(local_28,local_50);
    local_48 = *piVar2 + local_48;
  }
  FUN_140003270(local_28);
  if (DAT_140072038 != (local_10 ^ (ulonglong)(local_28 + 4))) {
    FUN_140012970();
  }
  return local_48;
}

