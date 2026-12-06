
void FUN_140001ef0(void)

{
  int iVar1;
  int local_10;
  
  for (iVar1 = 0; iVar1 < 4; iVar1 = iVar1 + 1) {
    for (local_10 = 0; local_10 < 5; local_10 = local_10 + 1) {
      *(int *)(&DAT_140038170 + (longlong)local_10 * 4 + (longlong)iVar1 * 0x14) =
           iVar1 * 10 + local_10;
    }
  }
  return;
}

