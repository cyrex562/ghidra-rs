
void FUN_00401df4(void)

{
  int iVar1;
  int iVar2;
  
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

