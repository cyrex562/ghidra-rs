
/* WARNING: Removing unreachable block (ram,0x000106a4) */
/* WARNING: Removing unreachable block (ram,0x000106e4) */

undefined8 goto_retry(int param_1)

{
  uint uVar1;
  int iVar2;
  uint uVar3;
  bool bVar4;
  
  iVar2 = 0;
  uVar3 = 0;
  uVar1 = 0;
  do {
    uVar1 = uVar1 + iVar2;
    if (param_1 <= (int)uVar1) break;
    bVar4 = uVar3 < 0x13;
    uVar3 = uVar3 + 1;
    iVar2 = iVar2 + 3;
  } while (bVar4);
  uVar3 = uVar1;
  if (100 < uVar1) {
    uVar3 = -uVar1;
  }
  return CONCAT44(-uVar1,uVar3);
}

