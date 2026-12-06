
undefined8 * big_make(double param_1,undefined8 *param_2,int param_3)

{
  long in_FS_OFFSET;
  int local_6c;
  int local_68;
  undefined4 uStack_64;
  double local_60 [4];
  undefined8 local_40;
  undefined8 local_38;
  long local_30;
  long local_20;
  
  local_20 = *(long *)(in_FS_OFFSET + 0x28);
  memset(&local_68,0,0x40);
  for (local_6c = 0; local_6c < 4; local_6c = local_6c + 1) {
    local_60[local_6c] = (double)local_6c + param_1;
    local_30 = (long)local_60[local_6c] + local_30;
  }
  local_68 = param_3;
  snprintf((char *)&local_40,0x10,"big-%d",param_3);
  *param_2 = CONCAT44(uStack_64,local_68);
  param_2[1] = local_60[0];
  param_2[2] = local_60[1];
  param_2[3] = local_60[2];
  param_2[4] = local_60[3];
  param_2[5] = local_40;
  param_2[6] = local_38;
  param_2[7] = local_30;
  if (local_20 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return param_2;
}

