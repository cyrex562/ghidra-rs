
undefined8 unixCurrentTime(undefined8 param_1,double *param_2)

{
  timeval local_30;
  
  gettimeofday(&local_30,(__timezone_ptr_t)0x0);
  *param_2 = (double)(local_30.tv_usec / 1000 + local_30.tv_sec * 1000 + 0xbfc83e532200) /
             86400000.0;
  return 0;
}

