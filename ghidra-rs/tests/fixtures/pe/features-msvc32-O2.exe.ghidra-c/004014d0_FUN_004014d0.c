
int __cdecl FUN_004014d0(char *param_1,char *param_2)

{
  char *pcVar1;
  int iVar2;
  
  pcVar1 = strstr(param_1,param_2);
  iVar2 = -1;
  if (pcVar1 != (char *)0x0) {
    iVar2 = (int)pcVar1 - (int)param_1;
  }
  return iVar2;
}

