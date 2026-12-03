
void FUN_140001ff0(longlong param_1)

{
  char *pcVar1;
  longlong lVar2;
  
  lVar2 = -1;
  do {
    pcVar1 = (char *)(param_1 + 1 + lVar2);
    lVar2 = lVar2 + 1;
  } while (*pcVar1 != '\0');
  return;
}

