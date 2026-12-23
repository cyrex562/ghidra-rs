
void sqlite3_str_reset(long *param_1)

{
  int iVar1;
  long lVar2;
  undefined8 uVar3;
  undefined8 *puVar4;
  
  if ((*(byte *)((long)param_1 + 0x1d) >> 2 & 1) == 0) goto LAB_01034e38;
  puVar4 = (undefined8 *)param_1[1];
  if (puVar4 != (undefined8 *)0x0) {
    lVar2 = *param_1;
    if (lVar2 == 0) {
LAB_01034dd0:
      if (sqlite3Config != 0) {
        iVar1 = (*DAT_01118580)(puVar4);
        sqlite3Stat = sqlite3Stat - iVar1;
        DAT_0111a540 = DAT_0111a540 + -1;
      }
      (*DAT_01118570)(puVar4);
    }
    else if (*(long *)(lVar2 + 0x2f8) == 0) {
      if (*(undefined8 **)(lVar2 + 0x1e8) <= puVar4) goto LAB_01034dd0;
      if (puVar4 < *(undefined8 **)(lVar2 + 0x1d8)) {
        if (puVar4 < *(undefined8 **)(lVar2 + 0x1e0)) goto LAB_01034dd0;
        uVar3 = *(undefined8 *)(lVar2 + 0x1c0);
        *(undefined8 **)(lVar2 + 0x1c0) = puVar4;
        *puVar4 = uVar3;
      }
      else {
        uVar3 = *(undefined8 *)(lVar2 + 0x1d0);
        *(undefined8 **)(lVar2 + 0x1d0) = puVar4;
        *puVar4 = uVar3;
      }
    }
    else {
      measureAllocationSize(lVar2,puVar4);
    }
  }
  *(byte *)((long)param_1 + 0x1d) = *(byte *)((long)param_1 + 0x1d) & 0xfb;
LAB_01034e38:
  *(undefined4 *)(param_1 + 2) = 0;
  *(undefined4 *)(param_1 + 3) = 0;
  param_1[1] = 0;
  return;
}

