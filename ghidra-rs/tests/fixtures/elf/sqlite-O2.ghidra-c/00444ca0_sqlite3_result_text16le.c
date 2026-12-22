
void sqlite3_result_text16le(long *param_1,undefined8 param_2,int param_3,undefined8 param_4)

{
  int iVar1;
  long lVar2;
  
  iVar1 = sqlite3VdbeMemSetStr(*param_1,param_2,(long)param_3,2,param_4);
  if (iVar1 == 0) {
    return;
  }
  lVar2 = *param_1;
  if (iVar1 == 0x12) {
    *(undefined4 *)((long)param_1 + 0x24) = 0x12;
    sqlite3VdbeMemSetStr(lVar2,"string or blob too big",0xffffffffffffffff,1,0);
    return;
  }
  if ((*(byte *)(lVar2 + 9) & 0x24) == 0) {
    *(undefined2 *)(lVar2 + 8) = 1;
  }
  else {
    vdbeMemClearExternAndSetNull();
    lVar2 = *param_1;
  }
  *(undefined4 *)((long)param_1 + 0x24) = 7;
  sqlite3OomFault(*(undefined8 *)(lVar2 + 0x28));
  return;
}

