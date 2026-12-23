
uint __cdecl strlen(schar *param_1)

{
  int iVar1;
  uint uVar2;
  
  uVar2 = 0xffffffff;
  do {
    iVar1 = uVar2 + 1;
    uVar2 = uVar2 + 1;
  } while (param_1[iVar1] != '\0');
  return uVar2;
}

