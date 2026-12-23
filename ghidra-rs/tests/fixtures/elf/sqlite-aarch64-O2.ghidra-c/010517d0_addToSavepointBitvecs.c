
void addToSavepointBitvecs(long param_1,uint param_2)

{
  long lVar1;
  int iVar2;
  long lVar3;
  long lVar4;
  
  iVar2 = *(int *)(param_1 + 0x80);
  if (0 < iVar2) {
    lVar3 = 0;
    lVar4 = 0;
    do {
      lVar1 = *(long *)(param_1 + 0x78) + lVar3;
      if (param_2 <= *(uint *)(lVar1 + 0x18)) {
        sqlite3BitvecSet(*(undefined8 *)(lVar1 + 0x10),param_2);
        iVar2 = *(int *)(param_1 + 0x80);
      }
      lVar4 = lVar4 + 1;
      lVar3 = lVar3 + 0x38;
    } while (lVar4 < iVar2);
  }
  return;
}

