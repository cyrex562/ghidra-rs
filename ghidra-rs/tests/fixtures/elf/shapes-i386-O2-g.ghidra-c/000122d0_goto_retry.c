
/* WARNING: Unknown calling convention */

int goto_retry(int limit)

{
  uint uVar1;
  int iVar2;
  uint uVar3;
  bool bVar4;
  
                    /* Unresolved local var: int tries@[???]
                       Unresolved local var: int acc@[???] */
  uVar3 = 0;
  iVar2 = 0;
  uVar1 = 0;
  do {
    uVar1 = uVar1 + iVar2;
    if (limit <= (int)uVar1) break;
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

