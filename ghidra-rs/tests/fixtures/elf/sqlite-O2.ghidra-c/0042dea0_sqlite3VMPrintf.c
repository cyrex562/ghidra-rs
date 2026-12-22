
undefined1 * sqlite3VMPrintf(long param_1)

{
  undefined1 *puVar1;
  long in_FS_OFFSET;
  long local_88;
  undefined1 *puStack_80;
  undefined4 local_78;
  int local_74;
  uint local_70;
  ushort local_6c;
  undefined1 local_68 [72];
  long local_20;
  
  local_74 = *(int *)(param_1 + 0x88);
  local_20 = *(long *)(in_FS_OFFSET + 0x28);
  puStack_80 = local_68;
  local_78 = 0x46;
  local_70 = 0;
  local_6c = 0x100;
  local_88 = param_1;
  sqlite3_str_vappendf(&local_88);
  puVar1 = puStack_80;
  if (((puStack_80 != (undefined1 *)0x0) && (puStack_80[local_70] = 0, local_74 != 0)) &&
     ((local_6c & 0x400) == 0)) {
    puVar1 = (undefined1 *)strAccumFinishRealloc(&local_88);
  }
  if ((char)local_6c == '\a') {
    sqlite3OomFault(param_1);
  }
  if (local_20 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return puVar1;
}

