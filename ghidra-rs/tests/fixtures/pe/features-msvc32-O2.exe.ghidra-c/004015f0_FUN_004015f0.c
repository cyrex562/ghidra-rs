
void FUN_004015f0(void)

{
  int iVar1;
  int iVar2;
  
  iVar2 = 0;
  iVar1 = 0;
  do {
    *(int *)((int)&DAT_004050a8 + iVar1) = iVar2;
    *(int *)((int)&DAT_004050ac + iVar1) = iVar2 + 1;
    *(int *)((int)&DAT_004050b0 + iVar1) = iVar2 + 2;
    *(int *)((int)&DAT_004050b4 + iVar1) = iVar2 + 3;
    *(int *)((int)&DAT_004050b8 + iVar1) = iVar2 + 4;
    iVar2 = iVar2 + 10;
    iVar1 = iVar1 + 0x14;
  } while (iVar1 != 0x50);
  return;
}

