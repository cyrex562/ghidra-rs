
void btreeEndTransaction(long *param_1)

{
  long lVar1;
  char cVar2;
  undefined8 *puVar3;
  undefined8 *puVar4;
  long lVar5;
  int iVar6;
  long lVar7;
  undefined8 *puVar8;
  ushort uVar9;
  
  lVar7 = *param_1;
  lVar1 = param_1[1];
  lVar5 = param_1[2];
  *(undefined1 *)(lVar1 + 0x23) = 0;
  if ((char)lVar5 == '\0') goto LAB_0105b630;
  if (1 < *(int *)(lVar7 + 0xd4)) {
    if (*(long **)(lVar1 + 0x80) == param_1) {
      lVar7 = *(long *)(lVar1 + 0x78);
      *(undefined8 *)(lVar1 + 0x80) = 0;
      *(ushort *)(lVar1 + 0x28) = *(ushort *)(lVar1 + 0x28) & 0xff3f;
      for (; lVar7 != 0; lVar7 = *(long *)(lVar7 + 0x10)) {
        *(undefined1 *)(lVar7 + 0xc) = 1;
      }
    }
    *(undefined1 *)(param_1 + 2) = 1;
    return;
  }
  puVar3 = (undefined8 *)(lVar1 + 0x78);
  puVar8 = *(undefined8 **)(lVar1 + 0x78);
joined_r0x0105b55c:
  puVar4 = puVar8;
  if (puVar4 != (undefined8 *)0x0) {
    puVar8 = puVar4 + 2;
    if ((long *)*puVar4 == param_1) goto code_r0x0105b598;
    goto LAB_0105b57c;
  }
  if (*(long **)(lVar1 + 0x80) == param_1) {
    iVar6 = *(int *)(lVar1 + 0x3c);
    *(undefined8 *)(lVar1 + 0x80) = 0;
    uVar9 = 0xff3f;
LAB_0105b614:
    *(ushort *)(lVar1 + 0x28) = *(ushort *)(lVar1 + 0x28) & uVar9;
  }
  else {
    iVar6 = *(int *)(lVar1 + 0x3c);
    if (iVar6 == 2) {
      uVar9 = 0xff7f;
      goto LAB_0105b614;
    }
  }
  *(int *)(lVar1 + 0x3c) = iVar6 + -1;
  if (iVar6 + -1 == 0) {
    *(undefined1 *)(lVar1 + 0x24) = 0;
  }
LAB_0105b630:
  cVar2 = *(char *)(lVar1 + 0x24);
  *(undefined1 *)(param_1 + 2) = 0;
  if ((cVar2 == '\0') && (*(long *)(lVar1 + 0x18) != 0)) {
    *(undefined8 *)(lVar1 + 0x18) = 0;
    releasePageOne();
    return;
  }
  return;
code_r0x0105b598:
  iVar6 = *(int *)(puVar4 + 1);
  puVar8 = (undefined8 *)puVar4[2];
  *puVar3 = puVar8;
  if (iVar6 != 1) {
    if (sqlite3Config != 0) {
      iVar6 = (*DAT_01118580)(puVar4);
      sqlite3Stat = sqlite3Stat - iVar6;
      DAT_0111a540 = DAT_0111a540 + -1;
    }
    (*DAT_01118570)(puVar4);
    puVar8 = puVar3;
LAB_0105b57c:
    puVar3 = puVar8;
    puVar8 = (undefined8 *)*puVar8;
  }
  goto joined_r0x0105b55c;
}

