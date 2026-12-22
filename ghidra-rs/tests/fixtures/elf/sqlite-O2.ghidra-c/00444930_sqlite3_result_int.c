
void sqlite3_result_int(long *param_1,int param_2)

{
  param_1 = (long *)*param_1;
  if ((*(byte *)((long)param_1 + 9) & 0x24) == 0) {
    *param_1 = (long)param_2;
    *(undefined2 *)(param_1 + 1) = 4;
    return;
  }
  vdbeReleaseAndSetInt64();
  return;
}

