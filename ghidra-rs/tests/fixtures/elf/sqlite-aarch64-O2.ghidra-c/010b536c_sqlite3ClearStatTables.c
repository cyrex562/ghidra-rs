
void sqlite3ClearStatTables(long *param_1,ulong param_2,undefined8 param_3,undefined8 param_4)

{
  long lVar1;
  undefined8 uVar2;
  undefined1 auStack_48 [24];
  
  uVar2 = *(undefined8 *)
           (*(long *)(*param_1 + 0x20) +
           (-(param_2 >> 0x1f & 1) & 0xffffffe000000000 | (param_2 & 0xffffffff) << 5));
  sqlite3_snprintf(0x18,auStack_48,"sqlite_stat%d",1);
  lVar1 = sqlite3FindTable(*param_1,auStack_48,uVar2);
  if (lVar1 != 0) {
    sqlite3NestedParse(param_1,"DELETE FROM %Q.%s WHERE %s=%Q",uVar2,auStack_48,param_3,param_4);
  }
  sqlite3_snprintf(0x18,auStack_48,"sqlite_stat%d",2);
  lVar1 = sqlite3FindTable(*param_1,auStack_48,uVar2);
  if (lVar1 != 0) {
    sqlite3NestedParse(param_1,"DELETE FROM %Q.%s WHERE %s=%Q",uVar2,auStack_48,param_3,param_4);
  }
  sqlite3_snprintf(0x18,auStack_48,"sqlite_stat%d",3);
  lVar1 = sqlite3FindTable(*param_1,auStack_48,uVar2);
  if (lVar1 != 0) {
    sqlite3NestedParse(param_1,"DELETE FROM %Q.%s WHERE %s=%Q",uVar2,auStack_48,param_3,param_4);
  }
  sqlite3_snprintf(0x18,auStack_48,"sqlite_stat%d",4);
  lVar1 = sqlite3FindTable(*param_1,auStack_48,uVar2);
  if (lVar1 != 0) {
    sqlite3NestedParse(param_1,"DELETE FROM %Q.%s WHERE %s=%Q",uVar2,auStack_48,param_3,param_4);
  }
  return;
}

