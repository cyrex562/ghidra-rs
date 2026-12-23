
undefined8 sqlite3_trace_v2(long param_1,int param_2,long param_3,undefined8 param_4)

{
  int iVar1;
  long lVar2;
  
  lVar2 = 0;
  if (param_2 != 0) {
    lVar2 = param_3;
  }
  *(long *)(param_1 + 0xf0) = lVar2;
  *(undefined8 *)(param_1 + 0xf8) = param_4;
  iVar1 = 0;
  if (lVar2 != 0) {
    iVar1 = param_2;
  }
  *(char *)(param_1 + 0x6a) = (char)iVar1;
  return 0;
}

