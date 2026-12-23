
uint goto_retry(int param_1)

{
  bool bVar1;
  uint uVar2;
  int iVar3;
  uint uVar4;
  
                    /* 0x1578  17  goto_retry */
  iVar3 = 0;
  uVar4 = 0;
  uVar2 = 0;
  do {
    uVar2 = uVar2 + iVar3;
    if (param_1 <= (int)uVar2) break;
    bVar1 = uVar4 < 0x13;
    uVar4 = uVar4 + 1;
    iVar3 = iVar3 + 3;
  } while (bVar1);
  uVar4 = -uVar2;
  if (uVar2 < 0x65) {
    uVar4 = uVar2;
  }
  return uVar4;
}

