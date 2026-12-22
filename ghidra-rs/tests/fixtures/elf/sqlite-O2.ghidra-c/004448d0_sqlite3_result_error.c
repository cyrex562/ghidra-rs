
void sqlite3_result_error(undefined8 *param_1,undefined8 param_2,int param_3)

{
  *(undefined4 *)((long)param_1 + 0x24) = 1;
  sqlite3VdbeMemSetStr(*param_1,param_2,(long)param_3,1,0xffffffffffffffff);
  return;
}

