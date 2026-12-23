
int goto_retry(int limit)

{
  bool bVar1;
  uint uVar2;
  int iVar3;
  uint uVar4;
  
                    /* Unresolved local var: int tries@[???]
                       Unresolved local var: int acc@[???] */
  iVar3 = 0;
  uVar4 = 0;
  uVar2 = 0;
  do {
    uVar2 = uVar2 + iVar3;
    if (limit <= (int)uVar2) break;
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

