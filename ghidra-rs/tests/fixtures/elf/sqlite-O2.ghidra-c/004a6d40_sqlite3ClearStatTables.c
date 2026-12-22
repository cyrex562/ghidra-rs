
void sqlite3ClearStatTables(long *param_1,int param_2,undefined8 param_3,undefined8 param_4)

{
  undefined8 uVar1;
  long lVar2;
  int iVar3;
  long in_FS_OFFSET;
  undefined1 auStack_58 [24];
  long local_40;
  
  iVar3 = 1;
  local_40 = *(long *)(in_FS_OFFSET + 0x28);
  uVar1 = *(undefined8 *)((long)param_2 * 0x20 + *(long *)(*param_1 + 0x20));
  do {
    sqlite3_snprintf(0x18,auStack_58,"sqlite_stat%d",iVar3);
    lVar2 = sqlite3FindTable(*param_1,auStack_58,uVar1);
    if (lVar2 != 0) {
      sqlite3NestedParse(param_1,"DELETE FROM %Q.%s WHERE %s=%Q",uVar1,auStack_58,param_3,param_4);
    }
    iVar3 = iVar3 + 1;
  } while (iVar3 != 5);
  if (local_40 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return;
}

