
int unixSleep(undefined8 param_1,int param_2)

{
  uint __seconds;
  
  __seconds = (param_2 + 999999) / 1000000;
  sleep(__seconds);
  return __seconds * 1000000;
}

