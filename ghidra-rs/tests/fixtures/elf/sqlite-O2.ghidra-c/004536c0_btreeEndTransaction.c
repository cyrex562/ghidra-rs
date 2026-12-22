
void btreeEndTransaction(long *param_1)

{
  char cVar1;
  long lVar2;
  long lVar3;
  int iVar4;
  undefined8 *puVar5;
  undefined8 *puVar6;
  undefined8 *puVar7;
  
  lVar2 = param_1[1];
  lVar3 = *param_1;
  *(undefined1 *)(lVar2 + 0x23) = 0;
  if ((char)param_1[2] != '\0') {
    if (1 < *(int *)(lVar3 + 0xd4)) {
      if (param_1 == *(long **)(lVar2 + 0x80)) {
        *(ushort *)(lVar2 + 0x28) = *(ushort *)(lVar2 + 0x28) & 0xff3f;
        *(undefined8 *)(lVar2 + 0x80) = 0;
        for (lVar2 = *(long *)(lVar2 + 0x78); lVar2 != 0; lVar2 = *(long *)(lVar2 + 0x10)) {
          *(undefined1 *)(lVar2 + 0xc) = 1;
        }
      }
      *(undefined1 *)(param_1 + 2) = 1;
      return;
    }
    puVar6 = *(undefined8 **)(lVar2 + 0x78);
    puVar5 = (undefined8 *)(lVar2 + 0x78);
    while (puVar7 = puVar6, puVar6 != (undefined8 *)0x0) {
      while (puVar6 = (undefined8 *)puVar7[2], param_1 != (long *)*puVar7) {
        puVar5 = puVar7 + 2;
        puVar7 = puVar6;
        if (puVar6 == (undefined8 *)0x0) goto LAB_0045370f;
      }
      *puVar5 = puVar6;
      if (*(int *)(puVar7 + 1) != 1) {
        sqlite3_free();
        puVar6 = (undefined8 *)*puVar5;
      }
    }
LAB_0045370f:
    if (param_1 == *(long **)(lVar2 + 0x80)) {
      *(ushort *)(lVar2 + 0x28) = *(ushort *)(lVar2 + 0x28) & 0xff3f;
      *(undefined8 *)(lVar2 + 0x80) = 0;
    }
    else if (*(int *)(lVar2 + 0x3c) == 2) {
      *(ushort *)(lVar2 + 0x28) = *(ushort *)(lVar2 + 0x28) & 0xff7f;
      *(undefined4 *)(lVar2 + 0x3c) = 1;
      goto LAB_00453790;
    }
    iVar4 = *(int *)(lVar2 + 0x3c) + -1;
    *(int *)(lVar2 + 0x3c) = iVar4;
    if (iVar4 == 0) {
      *(undefined1 *)(lVar2 + 0x24) = 0;
      *(undefined1 *)(param_1 + 2) = 0;
      goto LAB_00453734;
    }
  }
LAB_00453790:
  cVar1 = *(char *)(lVar2 + 0x24);
  *(undefined1 *)(param_1 + 2) = 0;
  if (cVar1 != '\0') {
    return;
  }
LAB_00453734:
  if (*(long *)(lVar2 + 0x18) != 0) {
    lVar3 = *(long *)(*(long *)(lVar2 + 0x18) + 0x70);
    *(undefined8 *)(lVar2 + 0x18) = 0;
    lVar2 = *(long *)(lVar3 + 0x28);
    sqlite3PcacheRelease();
    if (*(int *)(*(long *)(lVar2 + 0x118) + 0x18) == 0) {
      pagerUnlockAndRollback(lVar2);
      return;
    }
  }
  return;
}

