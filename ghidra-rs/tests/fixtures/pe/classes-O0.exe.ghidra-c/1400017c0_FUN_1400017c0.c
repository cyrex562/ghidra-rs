
int FUN_1400017c0(int param_1)

{
  int iVar1;
  ulonglong uVar2;
  int local_38;
  int local_30 [2];
  undefined8 local_28;
  int local_20 [2];
  int local_18 [2];
  undefined8 local_10;
  
  local_10 = DAT_140072038 ^ (ulonglong)(local_18 + 4);
  FUN_140002bf0(local_18,param_1,2);
  FUN_140002bf0(local_20,3,param_1 + 4);
  local_28 = FUN_140002c20(local_18,local_20);
  iVar1 = FUN_140002ca0((undefined4 *)&local_28,0);
  local_38 = FUN_140002ca0((undefined4 *)&local_28,1);
  local_38 = iVar1 * 10 + local_38;
  FUN_140002bf0(local_30,param_1 + 3,param_1 + 6);
  uVar2 = FUN_140002ce0((int *)&local_28,local_30);
  if ((uVar2 & 1) != 0) {
    local_38 = local_38 + 1000;
  }
  if (DAT_140072038 != (local_10 ^ (ulonglong)(local_18 + 4))) {
    FUN_140012970();
  }
  return local_38;
}

