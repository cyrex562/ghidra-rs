
long btreePageLookup(undefined8 *param_1,int param_2)

{
  undefined8 uVar1;
  undefined1 uVar2;
  long lVar3;
  long lVar4;
  
  lVar3 = sqlite3PagerLookup(*param_1);
  lVar4 = 0;
  if ((lVar3 != 0) && (lVar4 = *(long *)(lVar3 + 0x10), param_2 != *(int *)(lVar4 + 4))) {
    uVar1 = *(undefined8 *)(lVar3 + 8);
    *(long *)(lVar4 + 0x70) = lVar3;
    *(undefined8 **)(lVar4 + 0x48) = param_1;
    *(undefined8 *)(lVar4 + 0x50) = uVar1;
    uVar2 = 0;
    if (param_2 == 1) {
      uVar2 = 100;
    }
    *(int *)(lVar4 + 4) = param_2;
    *(undefined1 *)(lVar4 + 9) = uVar2;
  }
  return lVar4;
}

