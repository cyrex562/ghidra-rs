
void FUN_00402e94(void)

{
  bool bVar1;
  int unaff_r4;
  int iVar2;
  int iVar3;
  
  iVar2 = unaff_r4 << 2;
  do {
    iVar3 = iVar2 + -0x1000;
    bVar1 = 0xfff < iVar2;
    iVar2 = iVar3;
  } while (iVar3 != 0 && bVar1);
  return;
}

