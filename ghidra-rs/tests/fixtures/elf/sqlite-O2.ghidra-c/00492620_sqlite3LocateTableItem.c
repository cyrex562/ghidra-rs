
void sqlite3LocateTableItem(long *param_1,undefined4 param_2,long *param_3)

{
  long lVar1;
  undefined8 *puVar2;
  
  if (*param_3 == 0) {
    sqlite3LocateTable(param_1,param_2,param_3[2],param_3[1]);
    return;
  }
  lVar1 = (*(undefined8 **)(*param_1 + 0x20))[3];
  puVar2 = *(undefined8 **)(*param_1 + 0x20);
  while (*param_3 != lVar1) {
    lVar1 = puVar2[7];
    puVar2 = puVar2 + 4;
  }
  sqlite3LocateTable(param_1,param_2,param_3[2],*puVar2);
  return;
}

