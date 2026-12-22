
undefined1 * sqlite3_vmprintf(undefined8 param_1,undefined8 param_2)

{
  int iVar1;
  undefined1 *puVar2;
  long in_FS_OFFSET;
  undefined8 local_88;
  undefined1 *puStack_80;
  undefined8 local_78;
  uint local_70;
  ushort local_6c;
  undefined1 local_68 [72];
  long local_20;
  
  local_20 = *(long *)(in_FS_OFFSET + 0x28);
  iVar1 = sqlite3_initialize();
  puVar2 = (undefined1 *)0x0;
  if (iVar1 == 0) {
    puStack_80 = local_68;
    local_70 = 0;
    local_6c = 0;
    local_78 = 0x3b9aca0000000046;
    local_88 = 0;
    sqlite3_str_vappendf(&local_88,param_1,param_2);
    puVar2 = puStack_80;
    if (puStack_80 != (undefined1 *)0x0) {
      puStack_80[local_70] = 0;
      if ((local_78._4_4_ != 0) && ((local_6c & 0x400) == 0)) {
        puVar2 = (undefined1 *)strAccumFinishRealloc(&local_88);
      }
    }
  }
  if (local_20 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return puVar2;
}

