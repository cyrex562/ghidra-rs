
undefined1 *
sqlite3_mprintf(undefined8 param_1,undefined8 param_2,undefined8 param_3,undefined8 param_4,
               undefined8 param_5,undefined8 param_6,undefined8 param_7,undefined8 param_8,
               undefined8 param_9,undefined8 param_10,undefined8 param_11,undefined8 param_12,
               undefined8 param_13,undefined8 param_14,undefined1 param_15)

{
  char in_AL;
  int iVar1;
  undefined1 *puVar2;
  long in_FS_OFFSET;
  undefined8 local_158;
  undefined1 *puStack_150;
  undefined8 local_148;
  uint local_140;
  ushort local_13c;
  undefined4 local_130;
  undefined4 local_12c;
  undefined1 *local_128;
  undefined1 *local_120;
  undefined1 local_118 [72];
  long local_d0;
  undefined1 local_c8 [8];
  undefined8 local_c0;
  undefined8 local_b8;
  undefined8 local_b0;
  undefined8 local_a8;
  undefined8 local_a0;
  undefined8 local_98;
  undefined8 local_88;
  undefined8 local_78;
  undefined8 local_68;
  undefined8 local_58;
  undefined8 local_48;
  undefined8 local_38;
  undefined8 local_28;
  
  if (in_AL != '\0') {
    local_98 = param_1;
    local_88 = param_2;
    local_78 = param_3;
    local_68 = param_4;
    local_58 = param_5;
    local_48 = param_6;
    local_38 = param_7;
    local_28 = param_8;
  }
  local_d0 = *(long *)(in_FS_OFFSET + 0x28);
  local_c0 = param_10;
  local_b8 = param_11;
  local_b0 = param_12;
  local_a8 = param_13;
  local_a0 = param_14;
  iVar1 = sqlite3_initialize();
  puVar2 = (undefined1 *)0x0;
  if (iVar1 == 0) {
    local_128 = &param_15;
    local_130 = 8;
    local_120 = local_c8;
    local_12c = 0x30;
    iVar1 = sqlite3_initialize();
    if (iVar1 == 0) {
      puStack_150 = local_118;
      local_13c = 0;
      local_140 = 0;
      local_148 = 0x3b9aca0000000046;
      local_158 = 0;
      sqlite3_str_vappendf(&local_158,param_9,&local_130);
      puVar2 = puStack_150;
      if (puStack_150 != (undefined1 *)0x0) {
        puStack_150[local_140] = 0;
        if ((local_148._4_4_ != 0) && ((local_13c & 0x400) == 0)) {
          puVar2 = (undefined1 *)strAccumFinishRealloc(&local_158);
        }
      }
    }
  }
  if (local_d0 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return puVar2;
}

