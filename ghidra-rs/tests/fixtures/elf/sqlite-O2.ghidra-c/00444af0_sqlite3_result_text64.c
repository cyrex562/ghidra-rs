
void sqlite3_result_text64(undefined8 *param_1,undefined8 param_2,ulong param_3,code *param_4)

{
  if (param_3 < 0x80000000) {
    setResultStrOrError();
    return;
  }
  if (param_4 + -1 < (code *)0xfffffffffffffffe) {
    (*param_4)(param_2);
  }
  *(undefined4 *)((long)param_1 + 0x24) = 0x12;
  sqlite3VdbeMemSetStr(*param_1,"string or blob too big",0xffffffffffffffff,1,0);
  return;
}

