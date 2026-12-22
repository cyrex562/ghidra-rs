
/* WARNING: Removing unreachable block (ram,0x00481650) */
/* WARNING: Removing unreachable block (ram,0x00481654) */

char * copy_upper(char *param_1,char *param_2)

{
  size_t sVar1;
  ulonglong uVar2;
  char cVar3;
  
  sVar1 = strlen(param_2);
  uVar2 = 1;
  if (1 < (ulonglong)sVar1 + 1) {
    uVar2 = (ulonglong)sVar1 + 1;
  }
  do {
    cVar3 = *param_2;
    if ((byte)(cVar3 + 0x9fU) < 0x1a) {
      cVar3 = cVar3 + -0x20;
    }
    *param_1 = cVar3;
    uVar2 = uVar2 - 1;
    param_1 = param_1 + 1;
    param_2 = param_2 + 1;
  } while (uVar2 != 0);
  return param_1;
}

