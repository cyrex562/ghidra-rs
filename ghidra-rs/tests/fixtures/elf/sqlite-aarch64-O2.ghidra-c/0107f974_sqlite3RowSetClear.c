
void sqlite3RowSetClear(ulong *param_1)

{
  ulong *puVar1;
  int iVar2;
  ulong uVar3;
  undefined8 uVar4;
  ulong *puVar5;
  
  puVar1 = (ulong *)*param_1;
joined_r0x0107f994:
  if (puVar1 == (ulong *)0x0) {
    *param_1 = 0;
    *(undefined4 *)(param_1 + 6) = 0x10000;
    param_1[5] = 0;
    param_1[2] = 0;
    param_1[3] = 0;
    return;
  }
  uVar3 = param_1[1];
  puVar5 = (ulong *)*puVar1;
  if (uVar3 != 0) {
    if (*(long *)(uVar3 + 0x2f8) != 0) {
      measureAllocationSize(uVar3,puVar1);
      puVar1 = puVar5;
      goto joined_r0x0107f994;
    }
    if (puVar1 < *(ulong *)(uVar3 + 0x1e8)) {
      if (puVar1 < *(ulong *)(uVar3 + 0x1d8)) {
        if (puVar1 < *(ulong *)(uVar3 + 0x1e0)) goto LAB_0107f9f8;
        uVar4 = *(undefined8 *)(uVar3 + 0x1c0);
        *(ulong **)(uVar3 + 0x1c0) = puVar1;
        *puVar1 = uVar4;
        puVar1 = puVar5;
      }
      else {
        uVar4 = *(undefined8 *)(uVar3 + 0x1d0);
        *(ulong **)(uVar3 + 0x1d0) = puVar1;
        *puVar1 = uVar4;
        puVar1 = puVar5;
      }
      goto joined_r0x0107f994;
    }
  }
LAB_0107f9f8:
  if (sqlite3Config != 0) {
    iVar2 = (*DAT_01118580)(puVar1);
    sqlite3Stat = sqlite3Stat - iVar2;
    DAT_0111a540 = DAT_0111a540 + -1;
  }
  (*DAT_01118570)(puVar1);
  puVar1 = puVar5;
  goto joined_r0x0107f994;
}

