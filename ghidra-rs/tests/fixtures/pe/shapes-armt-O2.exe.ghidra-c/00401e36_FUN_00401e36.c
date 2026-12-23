
void FUN_00401e36(void)

{
  int iVar1;
  int iVar2;
  
  if (DAT_004370f4 != '\0') {
    return;
  }
  DAT_004370f4 = 1;
  iVar1 = 1;
  do {
    iVar2 = iVar1;
    iVar1 = iVar2 + 1;
  } while ((&DAT_00433a70)[iVar2] != 0);
  while (iVar2 = iVar2 + -1, iVar2 != 0) {
    (*(code *)(&DAT_00433a70)[iVar2])();
  }
  crt_atexit(&LAB_00401dcc_1);
  return;
}

