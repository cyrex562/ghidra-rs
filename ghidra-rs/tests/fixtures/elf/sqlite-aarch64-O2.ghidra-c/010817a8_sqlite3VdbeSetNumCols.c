
void sqlite3VdbeSetNumCols(long *param_1,int param_2)

{
  int iVar1;
  long lVar2;
  long *plVar3;
  undefined8 uVar4;
  long lVar5;
  undefined8 *puVar6;
  ulong uVar7;
  
  lVar5 = *param_1;
  if (*(ushort *)(param_1 + 0x19) != 0) {
    releaseMemArray(param_1[0x14],(ulong)*(ushort *)(param_1 + 0x19) << 1);
    puVar6 = (undefined8 *)param_1[0x14];
    if (puVar6 != (undefined8 *)0x0) {
      if (lVar5 != 0) {
        if (*(long *)(lVar5 + 0x2f8) != 0) {
          measureAllocationSize(lVar5,puVar6);
          goto LAB_0108186c;
        }
        if (puVar6 < *(undefined8 **)(lVar5 + 0x1e8)) {
          if (*(undefined8 **)(lVar5 + 0x1d8) <= puVar6) {
            uVar4 = *(undefined8 *)(lVar5 + 0x1d0);
            *(undefined8 **)(lVar5 + 0x1d0) = puVar6;
            *puVar6 = uVar4;
            goto LAB_0108186c;
          }
          if (*(undefined8 **)(lVar5 + 0x1e0) <= puVar6) {
            uVar4 = *(undefined8 *)(lVar5 + 0x1c0);
            *(undefined8 **)(lVar5 + 0x1c0) = puVar6;
            *puVar6 = uVar4;
            goto LAB_0108186c;
          }
        }
      }
      if (sqlite3Config != 0) {
        iVar1 = (*DAT_01118580)(puVar6);
        sqlite3Stat = sqlite3Stat - iVar1;
        DAT_0111a540 = DAT_0111a540 + -1;
      }
      (*DAT_01118570)(puVar6);
    }
  }
LAB_0108186c:
  uVar7 = (ulong)(uint)(param_2 << 1);
  *(short *)(param_1 + 0x19) = (short)param_2;
  lVar2 = sqlite3DbMallocRawNN(lVar5,(long)(param_2 << 1) * 0x38);
  param_1[0x14] = lVar2;
  if ((0 < param_2) && (lVar2 != 0)) {
    plVar3 = (long *)(lVar2 + 0x60);
    do {
      plVar3[-7] = lVar5;
      uVar7 = uVar7 - 2;
      *plVar3 = lVar5;
      *(undefined2 *)(plVar3 + -0xb) = 1;
      *(undefined2 *)(plVar3 + -4) = 1;
      *(undefined4 *)(plVar3 + -8) = 0;
      *(undefined4 *)(plVar3 + -1) = 0;
      plVar3 = plVar3 + 0xe;
    } while (uVar7 != 0);
  }
  return;
}

