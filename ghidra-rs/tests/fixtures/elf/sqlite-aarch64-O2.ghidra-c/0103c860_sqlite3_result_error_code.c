
void sqlite3_result_error_code(long *param_1,uint param_2)

{
  uint uVar1;
  ushort uVar2;
  char *pcVar3;
  
  uVar1 = param_2;
  if (param_2 == 0) {
    uVar1 = 0xffffffff;
  }
  uVar2 = *(ushort *)(*param_1 + 8);
  *(uint *)((long)param_1 + 0x24) = uVar1;
  if ((uVar2 & 1) == 0) {
    return;
  }
  if (param_2 == 0x204) {
    pcVar3 = "abort due to ROLLBACK";
  }
  else if (param_2 == 0x65) {
    pcVar3 = "no more rows available";
  }
  else if (param_2 == 100) {
    pcVar3 = "another row available";
  }
  else {
    param_2 = param_2 & 0xff;
    if ((param_2 < 0x1d) && ((1L << ((ulong)param_2 & 0x3f) & 0x1410004U) == 0)) {
      pcVar3 = (&sqlite3ErrStr_aMsg)[param_2];
    }
    else {
      pcVar3 = "unknown error";
    }
  }
  sqlite3VdbeMemSetStr(*param_1,pcVar3,0xffffffffffffffff,1,0);
  return;
}

