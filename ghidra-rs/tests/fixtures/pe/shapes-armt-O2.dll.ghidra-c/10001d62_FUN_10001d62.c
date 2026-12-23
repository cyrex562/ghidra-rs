
void FUN_10001d62(void)

{
  int iVar1;
  int iVar2;
  
  if (DAT_100360d0 != '\0') {
    return;
  }
  DAT_100360d0 = 1;
  iVar1 = 1;
  do {
    iVar2 = iVar1;
    iVar1 = iVar2 + 1;
  } while ((&DAT_10032920)[iVar2] != 0);
  while (iVar2 = iVar2 + -1, iVar2 != 0) {
    (*(code *)(&DAT_10032920)[iVar2])();
  }
  atexit(FUN_10001cf8 + 1);
  return;
}

