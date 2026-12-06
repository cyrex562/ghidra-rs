
int FUN_140001b90(char *param_1)

{
  bool bVar1;
  int iVar2;
  
  iVar2 = 0;
  bVar1 = false;
  while( true ) {
    for (; *param_1 == ' '; param_1 = param_1 + 1) {
      bVar1 = false;
    }
    if (*param_1 == '\0') break;
    iVar2 = iVar2 + (uint)!bVar1;
    bVar1 = true;
    param_1 = param_1 + 1;
  }
  return iVar2;
}

