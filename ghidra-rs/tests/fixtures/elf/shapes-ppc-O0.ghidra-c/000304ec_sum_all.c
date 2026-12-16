
/* WARNING: Restarted to delay deadcode elimination for space: stack */

int sum_all(int param_1,undefined4 param_2,undefined4 param_3,undefined4 param_4,undefined4 param_5,
           undefined4 param_6,undefined4 param_7,undefined4 param_8,int param_9)

{
  int unaff__r2;
  int *local_90;
  int local_80 [4];
  undefined4 local_70;
  undefined4 local_6c;
  undefined4 local_68;
  undefined4 local_64;
  int local_20;
  int local_1c;
  int local_18;
  byte local_14;
  undefined1 local_13;
  int *local_10;
  int *local_c;
  int local_8;
  
  local_8 = *(int *)(unaff__r2 + -0x7008);
  local_1c = 0;
  local_14 = 1;
  local_13 = 0;
  local_10 = &param_9;
  local_c = local_80;
  for (local_20 = 0; local_20 < param_1; local_20 = local_20 + 1) {
    if (local_14 < 8) {
      local_90 = (int *)((int)local_c + (int)(char)(local_14 << 2));
      local_14 = local_14 + 1;
    }
    else {
      local_14 = 8;
      local_90 = local_10;
      local_10 = local_10 + 1;
    }
    local_1c = local_1c + *local_90;
  }
  if (*(int *)(unaff__r2 + -0x7008) != local_8) {
    local_80[0] = param_1;
    local_80[1] = param_2;
    local_80[2] = param_3;
    local_80[3] = param_4;
    local_70 = param_5;
    local_6c = param_6;
    local_68 = param_7;
    local_64 = param_8;
    local_18 = param_1;
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return local_1c;
}

