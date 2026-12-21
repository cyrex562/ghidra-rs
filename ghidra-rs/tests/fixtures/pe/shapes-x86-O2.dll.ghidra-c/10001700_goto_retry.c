
uint __cdecl goto_retry(int param_1)

{
  uint uVar1;
  int iVar2;
  uint uVar3;
  bool bVar4;
  
                    /* 0x1700  17  goto_retry */
  uVar3 = 0;
  iVar2 = 0;
  uVar1 = 0;
  do {
    uVar1 = uVar1 + iVar2;
    if (param_1 <= (int)uVar1) break;
    iVar2 = iVar2 + 3;
    bVar4 = uVar3 < 0x13;
    uVar3 = uVar3 + 1;
  } while (bVar4);
  uVar3 = -uVar1;
  if (uVar1 < 0x65) {
    uVar3 = uVar1;
  }
  return uVar3;
}

