
undefined8 FUN_14009a550(longlong param_1,char *param_2)

{
  int iVar1;
  
  if ((*param_2 == -0x4e) || (*param_2 == -0x5a)) {
    if ((*(int *)(param_2 + 0x2c) < **(int **)(param_1 + 0x28)) &&
       (iVar1 = (*(int **)(param_1 + 0x28))[(longlong)*(int *)(param_2 + 0x2c) + 1], 0 < iVar1)) {
      *(int *)(param_2 + 0x2c) = iVar1;
    }
  }
  if ((param_2[4] & 1U) != 0) {
    if ((*(int *)(param_2 + 0x34) < **(int **)(param_1 + 0x28)) &&
       (iVar1 = (*(int **)(param_1 + 0x28))[(longlong)*(int *)(param_2 + 0x34) + 1], 0 < iVar1)) {
      *(int *)(param_2 + 0x34) = iVar1;
    }
  }
  return 0;
}

