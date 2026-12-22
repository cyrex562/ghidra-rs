
undefined8 unixCurrentTime(undefined8 param_1,double *param_2)

{
  long in_FS_OFFSET;
  timeval local_28;
  long local_10;
  
  local_10 = *(long *)(in_FS_OFFSET + 0x28);
  gettimeofday(&local_28,(__timezone_ptr_t)0x0);
  *param_2 = (double)(local_28.tv_sec * 1000 + 0xbfc83e532200 + local_28.tv_usec / 1000) /
             86400000.0;
  if (local_10 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return 0;
}

