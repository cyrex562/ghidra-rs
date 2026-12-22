
void walLimitSize(long param_1,long param_2)

{
  int iVar1;
  long in_FS_OFFSET;
  long local_28;
  long local_20;
  
  local_20 = *(long *)(in_FS_OFFSET + 0x28);
  if (sqlite3Hooks != (code *)0x0) {
    (*sqlite3Hooks)();
  }
  iVar1 = (**(code **)(**(long **)(param_1 + 0x10) + 0x30))(*(long **)(param_1 + 0x10),&local_28);
  if (iVar1 == 0) {
    if (local_28 <= param_2) {
      if (DAT_004db888 != (code *)0x0) {
        (*DAT_004db888)();
      }
      goto LAB_00429118;
    }
    iVar1 = (**(code **)(**(long **)(param_1 + 0x10) + 0x20))(*(long **)(param_1 + 0x10),param_2);
    if (DAT_004db888 != (code *)0x0) {
      (*DAT_004db888)();
    }
    if (iVar1 == 0) goto LAB_00429118;
  }
  else if (DAT_004db888 != (code *)0x0) {
    (*DAT_004db888)();
  }
  sqlite3_log(iVar1,"cannot limit WAL size: %s",*(undefined8 *)(param_1 + 0x80));
LAB_00429118:
  if (local_20 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return;
}

