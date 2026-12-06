
int FUN_1400023d0(char *param_1,char *param_2)

{
  char *pcVar1;
  int local_24;
  
  pcVar1 = strstr(param_1,param_2);
  if (pcVar1 == (char *)0x0) {
    local_24 = -1;
  }
  else {
    local_24 = (int)pcVar1 - (int)param_1;
  }
  return local_24;
}

