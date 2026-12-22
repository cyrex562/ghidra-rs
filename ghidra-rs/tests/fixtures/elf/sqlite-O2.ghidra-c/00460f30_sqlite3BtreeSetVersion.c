
void sqlite3BtreeSetVersion(long param_1,int param_2)

{
  long lVar1;
  long lVar2;
  char cVar3;
  ushort uVar4;
  int iVar5;
  
  cVar3 = (char)param_2;
  lVar1 = *(long *)(param_1 + 8);
  uVar4 = *(ushort *)(lVar1 + 0x28) | 0x20;
  if (param_2 != 1) {
    uVar4 = *(ushort *)(lVar1 + 0x28) & 0xffdf;
  }
  *(ushort *)(lVar1 + 0x28) = uVar4;
  iVar5 = sqlite3BtreeBeginTrans(param_1,0,0);
  if ((iVar5 == 0) &&
     ((lVar2 = *(long *)(*(long *)(lVar1 + 0x18) + 0x50), *(char *)(lVar2 + 0x12) != cVar3 ||
      (cVar3 != *(char *)(lVar2 + 0x13))))) {
    iVar5 = sqlite3BtreeBeginTrans(param_1,2,0);
    if (iVar5 == 0) {
      iVar5 = sqlite3PagerWrite(*(undefined8 *)(*(long *)(lVar1 + 0x18) + 0x70));
      if (iVar5 == 0) {
        *(ushort *)(lVar2 + 0x12) = CONCAT11(cVar3,cVar3);
      }
    }
  }
  *(ushort *)(lVar1 + 0x28) = *(ushort *)(lVar1 + 0x28) & 0xffdf;
  return;
}

