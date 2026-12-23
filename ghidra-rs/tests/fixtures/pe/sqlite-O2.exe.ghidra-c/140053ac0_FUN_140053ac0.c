
void FUN_140053ac0(longlong *param_1,int param_2)

{
  longlong lVar1;
  int iVar2;
  undefined8 *puVar3;
  longlong *plVar4;
  uint uVar5;
  
  lVar1 = *param_1;
  if (*(ushort *)(param_1 + 0x19) != 0) {
    FUN_14002f960((longlong *)param_1[0x14],(uint)*(ushort *)(param_1 + 0x19) * 2);
    puVar3 = (undefined8 *)param_1[0x14];
    if (puVar3 != (undefined8 *)0x0) {
      if (lVar1 != 0) {
        if (*(longlong *)(lVar1 + 0x300) != 0) {
          FUN_14001cf80(lVar1,(ulonglong)puVar3);
          goto LAB_140053b6b;
        }
        if (puVar3 < *(undefined8 **)(lVar1 + 0x1f0)) {
          if (*(undefined8 **)(lVar1 + 0x1e0) <= puVar3) {
            *puVar3 = *(undefined8 *)(lVar1 + 0x1d8);
            *(undefined8 **)(lVar1 + 0x1d8) = puVar3;
            goto LAB_140053b6b;
          }
          if (*(undefined8 **)(lVar1 + 0x1e8) <= puVar3) {
            *puVar3 = *(undefined8 *)(lVar1 + 0x1c8);
            *(undefined8 **)(lVar1 + 0x1c8) = puVar3;
            goto LAB_140053b6b;
          }
        }
      }
      if (DAT_14011ca28 != 0) {
        iVar2 = (*DAT_14011ca60)(puVar3);
        DAT_14011e7a0 = DAT_14011e7a0 - iVar2;
        DAT_14011e7e8 = DAT_14011e7e8 + -1;
      }
      (*DAT_14011ca50)(puVar3);
    }
  }
LAB_140053b6b:
  *(short *)(param_1 + 0x19) = (short)param_2;
  puVar3 = FUN_14001cfd0(lVar1,(longlong)(param_2 * 2) * 0x38);
  param_1[0x14] = (longlong)puVar3;
  if (0 < param_2 && puVar3 != (undefined8 *)0x0) {
    plVar4 = puVar3 + 5;
    uVar5 = param_2 * 2 + 1;
    do {
      *plVar4 = lVar1;
      *(undefined2 *)(plVar4 + -4) = 1;
      *(undefined4 *)(plVar4 + -1) = 0;
      plVar4 = plVar4 + 7;
      uVar5 = uVar5 - 1;
    } while (1 < uVar5);
  }
  return;
}

