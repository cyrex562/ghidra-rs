
void vdbeMemClear(long param_1)

{
  int iVar1;
  long lVar2;
  undefined8 uVar3;
  undefined8 *puVar4;
  
  if ((*(ushort *)(param_1 + 8) & 0x2400) != 0) {
    vdbeMemClearExternAndSetNull(param_1);
  }
  if (*(int *)(param_1 + 0x20) == 0) goto LAB_01061d44;
  lVar2 = *(long *)(param_1 + 0x28);
  puVar4 = *(undefined8 **)(param_1 + 0x18);
  if (lVar2 == 0) {
LAB_01061cf0:
    if (puVar4 != (undefined8 *)0x0) {
      if (sqlite3Config != 0) {
        iVar1 = (*DAT_01118580)(puVar4);
        sqlite3Stat = sqlite3Stat - iVar1;
        DAT_0111a540 = DAT_0111a540 + -1;
      }
      (*DAT_01118570)(puVar4);
    }
  }
  else if (*(long *)(lVar2 + 0x2f8) == 0) {
    if (*(undefined8 **)(lVar2 + 0x1e8) <= puVar4) goto LAB_01061cf0;
    if (puVar4 < *(undefined8 **)(lVar2 + 0x1d8)) {
      if (puVar4 < *(undefined8 **)(lVar2 + 0x1e0)) goto LAB_01061cf0;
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
  *(undefined4 *)(param_1 + 0x20) = 0;
LAB_01061d44:
  *(undefined8 *)(param_1 + 0x10) = 0;
  return;
}

