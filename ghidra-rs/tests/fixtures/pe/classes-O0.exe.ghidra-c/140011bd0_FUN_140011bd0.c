
char * FUN_140011bd0(undefined8 param_1,int param_2)

{
  if (param_2 + 2U < 0x23) {
    return &DAT_14005a218 + *(int *)(&DAT_14005a218 + (ulonglong)(param_2 + 2U) * 4);
  }
  return "unknown register";
}

