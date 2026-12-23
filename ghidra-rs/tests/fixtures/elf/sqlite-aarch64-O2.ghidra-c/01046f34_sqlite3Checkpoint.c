
/* WARNING: Removing unreachable block (ram,0x01046f90) */

int sqlite3Checkpoint(long param_1,uint param_2,int param_3,undefined8 param_4,undefined8 param_5)

{
  bool bVar1;
  long lVar2;
  bool bVar3;
  int iVar4;
  undefined8 uVar5;
  int iVar6;
  long lVar7;
  long *plVar8;
  ulong uVar9;
  long lVar10;
  long lVar11;
  
  iVar6 = *(int *)(param_1 + 0x28);
  if (iVar6 < 1) {
    return 0;
  }
  bVar3 = false;
  uVar9 = (ulong)param_2;
  lVar10 = 8;
  lVar11 = 1;
  do {
    if ((param_2 == 0xc) || (uVar9 == 0)) {
      plVar8 = *(long **)(*(long *)(param_1 + 0x20) + lVar10);
      if (plVar8 == (long *)0x0) {
        iVar4 = 0;
      }
      else {
        lVar2 = *plVar8;
        plVar8 = (long *)plVar8[1];
        plVar8[1] = lVar2;
        if (*(char *)((long)plVar8 + 0x24) == '\0') {
          lVar7 = *plVar8;
          iVar4 = 0;
          if (*(long *)(lVar7 + 0x120) != 0) {
            if (param_3 == 0) {
              uVar5 = 0;
            }
            else {
              uVar5 = *(undefined8 *)(lVar7 + 0xe0);
            }
            iVar4 = sqlite3WalCheckpoint
                              (*(long *)(lVar7 + 0x120),lVar2,param_3,uVar5,
                               *(undefined8 *)(lVar7 + 0xe8),*(undefined1 *)(lVar7 + 0xf),
                               *(undefined4 *)(lVar7 + 0xc0),*(undefined8 *)(lVar7 + 0x110),param_4,
                               param_5);
            iVar6 = *(int *)(param_1 + 0x28);
          }
        }
        else {
          iVar4 = 6;
        }
      }
      param_4 = 0;
      param_5 = 0;
      if (iVar4 == 5) {
        bVar3 = true;
        iVar4 = 0;
      }
      if (iVar4 != 0) break;
    }
    else {
      iVar4 = 0;
    }
    uVar9 = uVar9 - 1;
    lVar10 = lVar10 + 0x20;
    bVar1 = lVar11 < iVar6;
    lVar11 = lVar11 + 1;
  } while (bVar1);
  iVar6 = 5;
  if (!bVar3 || iVar4 != 0) {
    iVar6 = iVar4;
  }
  return iVar6;
}

