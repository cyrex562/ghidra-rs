
ulong find_sub(char *param_1,char *param_2)

{
  char *pcVar1;
  ulong uVar2;
  
  pcVar1 = strstr(param_1,param_2);
  uVar2 = 0xffffffff;
  if (pcVar1 != (char *)0x0) {
    uVar2 = (long)pcVar1 - (long)param_1 & 0xffffffff;
  }
  return uVar2;
}

