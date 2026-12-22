
ulong sqlite3Checkpoint(long param_1,int param_2,int param_3,undefined8 param_4,undefined8 param_5)

{
  long *plVar1;
  long *plVar2;
  long lVar3;
  long lVar4;
  bool bVar5;
  ulong uVar6;
  undefined8 uVar7;
  int iVar8;
  long lVar9;
  bool bVar10;
  
  if (*(int *)(param_1 + 0x28) < 1) {
    return 0;
  }
  bVar5 = false;
  lVar9 = 0;
  do {
    iVar8 = (int)lVar9;
    bVar10 = param_2 == iVar8 || param_2 == 0xc;
    if (param_2 == iVar8 || param_2 == 0xc) {
      plVar1 = *(long **)(lVar9 * 0x20 + *(long *)(param_1 + 0x20) + 8);
      if (plVar1 != (long *)0x0) {
        plVar2 = (long *)plVar1[1];
        lVar3 = *plVar1;
        plVar2[1] = lVar3;
        if (*(char *)((long)plVar2 + 0x24) != '\0') {
          return 6;
        }
        lVar4 = *plVar2;
        if (*(long *)(lVar4 + 0x120) != 0) {
          uVar7 = 0;
          if (param_3 != 0) {
            uVar7 = *(undefined8 *)(lVar4 + 0xe0);
          }
          uVar6 = sqlite3WalCheckpoint
                            (*(long *)(lVar4 + 0x120),lVar3,param_3,uVar7,
                             *(undefined8 *)(lVar4 + 0xe8),*(undefined1 *)(lVar4 + 0xf),
                             *(undefined4 *)(lVar4 + 0xc0),*(undefined8 *)(lVar4 + 0x110),param_4,
                             param_5);
          if ((int)uVar6 != 5) {
            bVar10 = (int)uVar6 == 0;
            param_5 = 0;
            param_4 = 0;
            goto LAB_00465487;
          }
          bVar5 = true;
        }
      }
      uVar6 = 0;
      param_5 = 0;
      param_4 = 0;
    }
    else {
      bVar10 = true;
      uVar6 = 0;
    }
LAB_00465487:
    lVar9 = lVar9 + 1;
    if (!(bool)(iVar8 + 1 < *(int *)(param_1 + 0x28) & bVar10)) {
      if ((int)uVar6 != 0) {
        return uVar6;
      }
      uVar6 = uVar6 & 0xffffffff;
      if (bVar5) {
        uVar6 = 5;
      }
      return uVar6;
    }
  } while( true );
}

