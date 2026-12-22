
void sqlite3_result_error_code(long *param_1,uint param_2)

{
  ushort uVar1;
  char *pcVar2;
  
  uVar1 = *(ushort *)(*param_1 + 8) & 1;
  if (param_2 == 0) {
    *(undefined4 *)((long)param_1 + 0x24) = 0xffffffff;
    if (uVar1 != 0) {
      pcVar2 = "not an error";
LAB_00444e6f:
      sqlite3VdbeMemSetStr(*param_1,pcVar2,0xffffffffffffffff,1,0);
      return;
    }
  }
  else {
    *(uint *)((long)param_1 + 0x24) = param_2;
    if (uVar1 != 0) {
      pcVar2 = "no more rows available";
      if ((((param_2 != 0x65) && (pcVar2 = "abort due to ROLLBACK", param_2 != 0x204)) &&
          (pcVar2 = "another row available", param_2 != 100)) &&
         ((0x1c < (param_2 & 0xff) || (pcVar2 = (&aMsg_69)[param_2 & 0xff], pcVar2 == (char *)0x0)))
         ) {
        pcVar2 = "unknown error";
      }
      goto LAB_00444e6f;
    }
  }
  return;
}

