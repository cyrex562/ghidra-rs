
char * FUN_14000f1c0(undefined8 param_1,int param_2)

{
  if (param_2 + 2U < 0x23) {
    return &DAT_1400571b8 + *(int *)(&DAT_1400571b8 + (ulonglong)(param_2 + 2U) * 4);
  }
  return "unknown register";
}

