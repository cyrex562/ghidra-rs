
int sum_all(undefined8 param_1,undefined8 param_2,undefined8 param_3,undefined8 param_4,
           undefined8 param_5,undefined8 param_6,undefined8 param_7,undefined8 param_8,int param_9,
           undefined8 param_10,undefined8 param_11,undefined8 param_12,undefined8 param_13,
           undefined8 param_14,int param_15)

{
  char in_AL;
  int *piVar1;
  ulong uVar2;
  long in_FS_OFFSET;
  int local_e0;
  int local_dc;
  uint local_d8;
  int *local_d0;
  int local_b8 [2];
  undefined8 local_b0;
  undefined8 local_a8;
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
  local_e0 = 0;
  local_d8 = 8;
  local_d0 = &param_15;
  for (local_dc = 0; local_dc < param_9; local_dc = local_dc + 1) {
    if (local_d8 < 0x30) {
      uVar2 = (ulong)local_d8;
      local_d8 = local_d8 + 8;
      piVar1 = (int *)((long)local_b8 + uVar2);
    }
    else {
      piVar1 = local_d0;
      local_d0 = local_d0 + 2;
    }
    local_e0 = local_e0 + *piVar1;
  }
  if (*(long *)(in_FS_OFFSET + 0x28) != *(long *)(in_FS_OFFSET + 0x28)) {
    local_b0 = param_10;
    local_a8 = param_11;
    local_a0 = param_12;
    local_98 = param_13;
    local_90 = param_14;
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return local_e0;
}

