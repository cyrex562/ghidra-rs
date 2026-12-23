
undefined8 sqlite3BtreeSavepoint(long *param_1,ulong param_2,int param_3)

{
  long *plVar1;
  undefined8 uVar2;
  uint uVar3;
  
  if ((param_1 == (long *)0x0) || ((char)param_1[2] != '\x02')) {
    return 0;
  }
  plVar1 = (long *)param_1[1];
  plVar1[1] = *param_1;
  if (((int)param_2 == 2) && (plVar1[2] != 0)) {
    param_2 = param_2 & 0xffffffff;
    uVar2 = saveCursorsOnList(plVar1[2],0,0);
    if ((int)uVar2 != 0) {
      return uVar2;
    }
  }
  uVar2 = sqlite3PagerSavepoint(*plVar1,param_2);
  if ((int)uVar2 == 0) {
    if ((param_3 < 0) && ((*(ushort *)(plVar1 + 5) >> 4 & 1) != 0)) {
      *(undefined4 *)(plVar1 + 8) = 0;
    }
    uVar2 = newDatabase(plVar1);
    uVar3 = *(uint *)(*(long *)(plVar1[3] + 0x50) + 0x1c);
    uVar3 = (uVar3 & 0xff00ff00) >> 8 | (uVar3 & 0xff00ff) << 8;
    uVar3 = uVar3 >> 0x10 | uVar3 << 0x10;
    if (uVar3 == 0) {
      uVar3 = *(uint *)(*plVar1 + 0x20);
    }
    *(uint *)(plVar1 + 8) = uVar3;
  }
  return uVar2;
}

