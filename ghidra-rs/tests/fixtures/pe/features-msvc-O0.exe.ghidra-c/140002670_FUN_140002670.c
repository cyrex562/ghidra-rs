
int FUN_140002670(char *param_1,char *param_2)

{
  char *pcVar1;
  int local_18;
  
  pcVar1 = strstr(param_1,param_2);
  if (pcVar1 == (char *)0x0) {
    local_18 = -1;
  }
  else {
    local_18 = (int)pcVar1 - (int)param_1;
  }
  return local_18;
}

