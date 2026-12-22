
void sqlite3_result_error_toobig(undefined8 *param_1)

{
  *(undefined4 *)((long)param_1 + 0x24) = 0x12;
  sqlite3VdbeMemSetStr(*param_1,"string or blob too big",0xffffffffffffffff,1,0);
  return;
}

