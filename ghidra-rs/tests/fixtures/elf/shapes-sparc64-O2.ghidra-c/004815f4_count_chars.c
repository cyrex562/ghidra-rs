
/* WARNING: Removing unreachable block (ram,0x004815f4) */
/* WARNING: Removing unreachable block (ram,0x00481648) */

longlong count_chars(char *param_1,char param_2)

{
  char cVar1;
  int iVar2;
  
  if (*param_1 == '\0') {
    iVar2 = 0;
  }
  else {
    iVar2 = 0;
    cVar1 = *param_1;
    do {
      param_1 = param_1 + 1;
      iVar2 = iVar2 + (uint)(cVar1 == param_2);
      cVar1 = *param_1;
    } while (*param_1 != '\0');
  }
  return (longlong)iVar2;
}

