
ulong * big_make(double param_1,ulong *param_2,uint param_3)

{
  long in_FS_OFFSET;
  ulong uStack_30;
  undefined4 uStack_28;
  undefined4 uStack_24;
  ulong uStack_20;
  long local_10;
  
  local_10 = *(long *)(in_FS_OFFSET + 0x28);
  uStack_30 = 0;
  uStack_28 = 0;
  uStack_24 = 0;
  uStack_20 = (long)(param_1 + 0.0) + (long)(param_1 + 1.0) + (long)(param_1 + 2.0) +
              (long)(param_1 + 3.0);
  __snprintf_chk(&uStack_30,0x10,2,0x10,"big-%d",param_3);
  *param_2 = (ulong)param_3;
  param_2[1] = (ulong)(param_1 + 0.0);
  param_2[2] = (ulong)(param_1 + 1.0);
  param_2[3] = (ulong)(param_1 + 2.0);
  param_2[4] = (ulong)(param_1 + 3.0);
  param_2[5] = uStack_30;
  param_2[6] = CONCAT44(uStack_24,uStack_28);
  param_2[7] = uStack_20;
  if (local_10 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return param_2;
}

