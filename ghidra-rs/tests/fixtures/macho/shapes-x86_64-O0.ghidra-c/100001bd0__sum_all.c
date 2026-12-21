
/* WARNING: Restarted to delay deadcode elimination for space: stack */

int _sum_all(undefined8 param_1,undefined8 param_2,undefined8 param_3,undefined8 param_4,
            undefined8 param_5,undefined8 param_6,undefined8 param_7,undefined8 param_8,int param_9,
            undefined8 param_10,undefined8 param_11,undefined8 param_12,undefined8 param_13,
            undefined8 param_14,int param_15)

{
  char in_AL;
  int *local_100;
  int local_e8 [2];
  undefined8 local_e0;
  undefined8 local_d8;
  undefined8 local_d0;
  undefined8 local_c8;
  undefined8 local_c0;
  undefined8 local_b8;
  undefined8 local_a8;
  undefined8 local_98;
  undefined8 local_88;
  undefined8 local_78;
  undefined8 local_68;
  undefined8 local_58;
  undefined8 local_48;
  int local_34;
  int local_30;
  int local_2c;
  uint local_28;
  undefined4 local_24;
  int *local_20;
  int *local_18;
  long local_10;
  
  if (in_AL != '\0') {
    local_b8 = param_1;
    local_a8 = param_2;
    local_98 = param_3;
    local_88 = param_4;
    local_78 = param_5;
    local_68 = param_6;
    local_58 = param_7;
    local_48 = param_8;
  }
  local_10 = *(long *)PTR____stack_chk_guard_100003008;
  local_30 = 0;
  local_18 = local_e8;
  local_20 = &param_15;
  local_24 = 0x30;
  local_28 = 8;
  for (local_34 = 0; local_34 < param_9; local_34 = local_34 + 1) {
    if (local_28 < 0x29) {
      local_100 = (int *)((long)local_18 + (long)(int)local_28);
      local_28 = local_28 + 8;
    }
    else {
      local_100 = local_20;
      local_20 = local_20 + 2;
    }
    local_30 = *local_100 + local_30;
  }
  if (*(long *)PTR____stack_chk_guard_100003008 != local_10) {
    local_e0 = param_10;
    local_d8 = param_11;
    local_d0 = param_12;
    local_c8 = param_13;
    local_c0 = param_14;
    local_2c = param_9;
                    /* WARNING: Subroutine does not return */
    ___stack_chk_fail();
  }
  return local_30;
}

