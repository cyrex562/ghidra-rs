
int FUN_1400014e0(char *param_1,char *param_2)

{
  char *pcVar1;
  
  pcVar1 = strstr(param_1,param_2);
  if (pcVar1 == (char *)0x0) {
    return -1;
  }
  return (int)pcVar1 - (int)param_1;
}

