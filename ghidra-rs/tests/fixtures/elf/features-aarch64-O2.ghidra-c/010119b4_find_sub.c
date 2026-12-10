
int find_sub(char *param_1,char *param_2)

{
  int iVar1;
  char *pcVar2;
  
  pcVar2 = strstr(param_1,param_2);
  iVar1 = (int)pcVar2 - (int)param_1;
  if (pcVar2 == (char *)0x0) {
    iVar1 = -1;
  }
  return iVar1;
}

