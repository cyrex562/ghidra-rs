
long sqlite3_snprintf(undefined8 param_1,undefined8 param_2,undefined8 param_3,undefined8 param_4,
                     undefined8 param_5,undefined8 param_6,undefined8 param_7,undefined8 param_8,
                     int param_9,long param_10,undefined8 param_11,undefined8 param_12,
                     undefined8 param_13,undefined8 param_14,undefined1 param_15)

{
  char in_AL;
  long in_FS_OFFSET;
  undefined8 local_f8;
  long lStack_f0;
  int local_e8;
  ulong local_e4;
  undefined2 local_dc;
  undefined4 local_d8;
  undefined4 local_d4;
  undefined1 *local_d0;
  undefined1 *local_c8;
  long local_c0;
  undefined1 local_b8 [24];
  undefined8 local_a0;
  undefined8 local_98;
  undefined8 local_90;
  undefined8 local_88;
  undefined8 local_78;
  undefined8 local_68;
  undefined8 local_58;
  undefined8 local_48;
  undefined8 local_38;
  undefined8 local_28;
  undefined8 local_18;
  
  if (in_AL != '\0') {
    local_88 = param_1;
    local_78 = param_2;
    local_68 = param_3;
    local_58 = param_4;
    local_48 = param_5;
    local_38 = param_6;
    local_28 = param_7;
    local_18 = param_8;
  }
  local_c0 = *(long *)(in_FS_OFFSET + 0x28);
  local_d0 = &param_15;
  local_c8 = local_b8;
  local_d8 = 0x18;
  local_d4 = 0x30;
  local_a0 = param_12;
  local_98 = param_13;
  local_90 = param_14;
  if (0 < param_9) {
    local_dc = 0;
    local_e4 = 0;
    local_f8 = 0;
    lStack_f0 = param_10;
    local_e8 = param_9;
    sqlite3_str_vappendf(&local_f8,param_11,&local_d8);
    *(undefined1 *)(param_10 + (local_e4 >> 0x20)) = 0;
  }
  if (local_c0 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return param_10;
}

