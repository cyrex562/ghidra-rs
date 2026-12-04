
bool FUN_140003400(longlong param_1,longlong param_2)

{
  int iVar1;
  bool bVar2;
  
  if (*(char **)(param_1 + 8) == *(char **)(param_2 + 8)) {
    bVar2 = true;
  }
  else {
    iVar1 = strcmp(*(char **)(param_1 + 8),*(char **)(param_2 + 8));
    bVar2 = iVar1 == 0;
  }
  return bVar2;
}

