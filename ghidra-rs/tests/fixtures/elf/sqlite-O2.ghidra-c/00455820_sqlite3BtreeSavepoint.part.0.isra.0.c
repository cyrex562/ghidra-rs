
void sqlite3BtreeSavepoint_part_0_isra_0(long param_1,long *param_2,int param_3,int param_4)

{
  int iVar1;
  uint uVar2;
  
  param_2[1] = param_1;
  if ((param_3 == 2) && (param_2[2] != 0)) {
    iVar1 = saveCursorsOnList(param_2[2],0,0);
    if (iVar1 != 0) {
      return;
    }
  }
  if (*(int *)(*param_2 + 0x30) == 0) {
    iVar1 = sqlite3PagerSavepoint_part_0(*param_2,param_3,param_4);
    if (iVar1 == 0) {
      if ((param_4 < 0) && ((*(byte *)(param_2 + 5) & 0x10) != 0)) {
        *(undefined4 *)(param_2 + 8) = 0;
      }
      newDatabase(param_2);
      uVar2 = *(uint *)(*(long *)(param_2[3] + 0x50) + 0x1c);
      if (uVar2 == 0) {
        uVar2 = *(uint *)(*param_2 + 0x20);
      }
      else {
        uVar2 = uVar2 >> 0x18 | (uVar2 & 0xff0000) >> 8 | (uVar2 & 0xff00) << 8 | uVar2 << 0x18;
      }
      *(uint *)(param_2 + 8) = uVar2;
    }
  }
  return;
}

