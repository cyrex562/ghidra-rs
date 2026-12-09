
int __cdecl FUN_00402680(char *param_1)

{
  char cVar1;
  bool bVar2;
  int iVar3;
  
  bVar2 = false;
  iVar3 = 0;
  cVar1 = *param_1;
  while (cVar1 != '\0') {
    if (*param_1 == ' ') {
      bVar2 = false;
    }
    else if (!bVar2) {
      bVar2 = true;
      iVar3 = iVar3 + 1;
    }
    param_1 = param_1 + 1;
    cVar1 = *param_1;
  }
  return iVar3;
}

