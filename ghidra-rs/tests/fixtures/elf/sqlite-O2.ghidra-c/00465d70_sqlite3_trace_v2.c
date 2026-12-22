
undefined8 sqlite3_trace_v2(long param_1,int param_2,long param_3,undefined8 param_4)

{
  if ((param_3 == 0) || (param_2 == 0)) {
    param_2 = 0;
    param_3 = 0;
  }
  *(char *)(param_1 + 0x6a) = (char)param_2;
  *(long *)(param_1 + 0xf0) = param_3;
  *(undefined8 *)(param_1 + 0xf8) = param_4;
  return 0;
}

