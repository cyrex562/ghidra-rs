
void renderLogMsg(undefined4 param_1)

{
  code *pcVar1;
  undefined1 *puVar2;
  long in_FS_OFFSET;
  undefined8 local_118;
  undefined1 *puStack_110;
  undefined8 local_108;
  uint local_100;
  ushort local_fc;
  undefined1 local_f8 [216];
  long local_20;
  
  local_20 = *(long *)(in_FS_OFFSET + 0x28);
  local_fc = 0;
  local_108 = 0xd2;
  local_100 = 0;
  puStack_110 = local_f8;
  local_118 = 0;
  sqlite3_str_vappendf(&local_118);
  pcVar1 = DAT_004d92d8;
  puVar2 = puStack_110;
  if (puStack_110 != (undefined1 *)0x0) {
    puStack_110[local_100] = 0;
    if ((local_108._4_4_ != 0) && ((local_fc & 0x400) == 0)) {
      puVar2 = (undefined1 *)strAccumFinishRealloc(&local_118);
    }
  }
  (*pcVar1)(DAT_004d92e0,param_1,puVar2);
  if (local_20 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return;
}

