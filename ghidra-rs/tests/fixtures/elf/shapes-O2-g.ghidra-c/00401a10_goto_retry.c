
int goto_retry(int limit)

{
  int iVar1;
  int iVar2;
  int iVar3;
  
  iVar3 = 0;
  iVar2 = 0;
  do {
    iVar1 = iVar2 * 3;
    iVar2 = iVar2 + 1;
    iVar3 = iVar3 + iVar1;
    if (limit <= iVar3) break;
  } while (iVar2 != 0x14);
  iVar2 = -iVar3;
  if (iVar3 < 0x65) {
    iVar2 = iVar3;
  }
  return iVar2;
}

