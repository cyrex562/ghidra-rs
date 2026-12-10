
int word_count(char *param_1)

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
    param_1 = param_1 + 1;
    if (!bVar1) {
      iVar2 = iVar2 + 1;
    }
    bVar1 = true;
  }
  return iVar2;
}

