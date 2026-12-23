
void sqlite3_result_int(long *param_1,int param_2)

{
  param_1 = (long *)*param_1;
  if ((*(ushort *)(param_1 + 1) & 0x2400) == 0) {
    *param_1 = (long)param_2;
    *(undefined2 *)(param_1 + 1) = 4;
    return;
  }
  vdbeReleaseAndSetInt64();
  return;
}

