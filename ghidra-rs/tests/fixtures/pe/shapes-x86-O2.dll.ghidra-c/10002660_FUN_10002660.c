
void __cdecl FUN_10002660(int param_1)

{
  char *pcVar1;
  int iVar2;
  
  iVar2 = -1;
  do {
    pcVar1 = (char *)(param_1 + 1 + iVar2);
    iVar2 = iVar2 + 1;
  } while (*pcVar1 != '\0');
  return;
}

