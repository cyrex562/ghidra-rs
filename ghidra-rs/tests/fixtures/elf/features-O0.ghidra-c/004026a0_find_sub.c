
long find_sub(char *param_1,char *param_2)

{
  char *pcVar1;
  long lVar2;
  
  pcVar1 = strstr(param_1,param_2);
  if (pcVar1 == (char *)0x0) {
    lVar2 = 0xffffffff;
  }
  else {
    lVar2 = (long)pcVar1 - (long)param_1;
  }
  return lVar2;
}

