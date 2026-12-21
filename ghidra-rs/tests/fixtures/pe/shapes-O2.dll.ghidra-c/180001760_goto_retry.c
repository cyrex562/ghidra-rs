
uint goto_retry(int param_1)

{
  int iVar1;
  uint uVar2;
  uint uVar3;
  bool bVar4;
  
                    /* 0x1760  17  goto_retry */
  uVar3 = 0;
  iVar1 = 0;
  uVar2 = 0;
  do {
    uVar2 = uVar2 + iVar1;
    if (param_1 <= (int)uVar2) break;
    iVar1 = iVar1 + 3;
    bVar4 = uVar3 < 0x13;
    uVar3 = uVar3 + 1;
  } while (bVar4);
  uVar3 = -uVar2;
  if (uVar2 < 0x65) {
    uVar3 = uVar2;
  }
  return uVar3;
}

