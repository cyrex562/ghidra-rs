
void FUN_14000e050(undefined8 *param_1,uint param_2)

{
  ulonglong uVar1;
  char *pcVar2;
  
  *(uint *)((longlong)param_1 + 0x24) = -(uint)(param_2 == 0) | param_2;
  if ((*(byte *)((longlong *)*param_1 + 1) & 1) != 0) {
    if (param_2 == 0x204) {
      pcVar2 = "abort due to ROLLBACK";
    }
    else if (param_2 == 0x65) {
      pcVar2 = "no more rows available";
    }
    else if (param_2 == 100) {
      pcVar2 = "another row available";
    }
    else {
      uVar1 = (ulonglong)param_2 & 0xff;
      pcVar2 = "unknown error";
      if (((uint)uVar1 < 0x1d) && ((0x1410004UL >> ((ulonglong)param_2 & 0x3f) & 1) == 0)) {
        pcVar2 = (&PTR_s_not_an_error_1401084f0)[uVar1];
      }
    }
    FUN_14000d980((longlong *)*param_1,(undefined8 *)pcVar2,-1,'\x01',(undefined *)0x0);
  }
  return;
}

