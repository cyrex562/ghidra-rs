
void FUN_1400a4810(undefined8 *param_1,undefined8 param_2,byte *param_3,ulonglong param_4)

{
  uint *puVar1;
  
  puVar1 = FUN_14007bd30((char *)param_1[3],param_2,param_3,param_4);
  *(char *)(param_1 + 4) = (char)puVar1;
  FUN_1400a44d0(param_1,param_2,param_3,param_4);
  return;
}

