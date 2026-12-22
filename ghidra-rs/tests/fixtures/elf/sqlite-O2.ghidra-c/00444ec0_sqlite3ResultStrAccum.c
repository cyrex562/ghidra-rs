
void sqlite3ResultStrAccum(undefined8 param_1,undefined8 *param_2)

{
  long lVar1;
  byte bVar2;
  
  if (*(char *)((long)param_2 + 0x1c) == '\0') {
    if ((*(byte *)((long)param_2 + 0x1d) & 4) != 0) {
      setResultStrOrError(param_1,param_2[1],*(undefined4 *)(param_2 + 3),1,sqlite3OomFault);
      return;
    }
    setResultStrOrError(param_1,"",0,1,0);
    bVar2 = *(byte *)((long)param_2 + 0x1d);
    if ((bVar2 & 4) == 0) goto LAB_00444f29;
    lVar1 = param_2[1];
  }
  else {
    sqlite3_result_error_code();
    bVar2 = *(byte *)((long)param_2 + 0x1d);
    if ((bVar2 & 4) == 0) goto LAB_00444f29;
    lVar1 = param_2[1];
  }
  if (lVar1 != 0) {
    sqlite3DbFreeNN(*param_2);
    bVar2 = *(byte *)((long)param_2 + 0x1d);
  }
  *(byte *)((long)param_2 + 0x1d) = bVar2 & 0xfb;
LAB_00444f29:
  *(undefined4 *)(param_2 + 2) = 0;
  *(undefined4 *)(param_2 + 3) = 0;
  param_2[1] = 0;
  return;
}

