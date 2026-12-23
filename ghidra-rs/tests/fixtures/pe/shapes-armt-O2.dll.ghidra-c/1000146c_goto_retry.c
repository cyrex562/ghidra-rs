
uint goto_retry(int param_1)

{
  uint uVar1;
  int iVar2;
  uint uVar3;
  bool bVar4;
  
                    /* 0x146d  17  goto_retry */
  iVar2 = 0;
  uVar1 = 0;
  uVar3 = 0;
  do {
    uVar1 = uVar1 + iVar2;
    if (param_1 <= (int)uVar1) break;
    iVar2 = iVar2 + 3;
    bVar4 = uVar3 < 0x13;
    uVar3 = uVar3 + 1;
  } while (bVar4);
  if (100 < uVar1) {
    uVar1 = -uVar1;
  }
  return uVar1;
}

