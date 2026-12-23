
undefined8 sqlite3WindowExtraAggFuncDepth(long param_1,char *param_2)

{
  if ((*param_2 == -0x59) && (*(int *)(param_1 + 0x20) <= (int)(uint)(byte)param_2[2])) {
    param_2[2] = param_2[2] + 1;
  }
  return 0;
}

