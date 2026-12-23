
void FUN_00401664(void)

{
  int iVar1;
  int iVar2;
  
  iVar1 = 1;
  do {
    iVar2 = iVar1;
    iVar1 = iVar2 + 1;
  } while ((&DAT_004329e8)[iVar2] != 0);
  while (iVar2 = iVar2 + -1, iVar2 != 0) {
    (*(code *)(&DAT_004329e8)[iVar2])();
  }
                    /* WARNING: Could not recover jumptable at 0x0042b76a. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  _crt_atexit(&LAB_0040163c_1);
  return;
}

