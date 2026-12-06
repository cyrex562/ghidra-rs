
uint FUN_140001cd0(char *param_1,char *param_2)

{
  char *pcVar1;
  
  pcVar1 = strstr(param_1,param_2);
  return -(uint)(pcVar1 == (char *)0x0) | (int)pcVar1 - (int)param_1;
}

