
void vdbeMergeEngineFree(int *param_1)

{
  undefined8 *puVar1;
  int iVar2;
  long lVar3;
  long lVar4;
  long lVar5;
  long lVar6;
  
  if (param_1 == (int *)0x0) {
    return;
  }
  if (0 < *param_1) {
    lVar4 = 0;
    lVar5 = 0;
    do {
      lVar6 = *(long *)(param_1 + 6);
      puVar1 = (undefined8 *)(lVar6 + lVar4);
      lVar3 = puVar1[4];
      if (lVar3 != 0) {
        if (sqlite3Config != 0) {
          iVar2 = (*DAT_01118580)(lVar3);
          sqlite3Stat = sqlite3Stat - iVar2;
          DAT_0111a540 = DAT_0111a540 + -1;
        }
        (*DAT_01118570)(lVar3);
      }
      lVar3 = puVar1[6];
      if (lVar3 != 0) {
        if (sqlite3Config != 0) {
          iVar2 = (*DAT_01118580)(lVar3);
          sqlite3Stat = sqlite3Stat - iVar2;
          DAT_0111a540 = DAT_0111a540 + -1;
        }
        (*DAT_01118570)(lVar3);
      }
      lVar6 = lVar6 + lVar4;
      if (*(long *)(lVar6 + 0x40) != 0) {
        (**(code **)(**(long **)(lVar6 + 0x18) + 0x90))(*(long **)(lVar6 + 0x18),0);
      }
      lVar6 = *(long *)(lVar6 + 0x48);
      if (lVar6 != 0) {
        vdbeMergeEngineFree(*(undefined8 *)(lVar6 + 8));
        if (sqlite3Config != 0) {
          iVar2 = (*DAT_01118580)(lVar6);
          sqlite3Stat = sqlite3Stat - iVar2;
          DAT_0111a540 = DAT_0111a540 + -1;
        }
        (*DAT_01118570)(lVar6);
      }
      lVar5 = lVar5 + 1;
      lVar4 = lVar4 + 0x50;
      puVar1[3] = 0;
      puVar1[2] = 0;
      puVar1[5] = 0;
      puVar1[4] = 0;
      puVar1[7] = 0;
      puVar1[6] = 0;
      puVar1[9] = 0;
      puVar1[8] = 0;
      puVar1[1] = 0;
      *puVar1 = 0;
    } while (lVar5 < *param_1);
  }
  if (sqlite3Config != 0) {
    iVar2 = (*DAT_01118580)(param_1);
    sqlite3Stat = sqlite3Stat - iVar2;
    DAT_0111a540 = DAT_0111a540 + -1;
  }
                    /* WARNING: Could not recover jumptable at 0x0106101c. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  (*DAT_01118570)(param_1);
  return;
}

