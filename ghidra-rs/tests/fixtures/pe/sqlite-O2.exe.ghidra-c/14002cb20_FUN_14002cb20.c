
void FUN_14002cb20(longlong *param_1)

{
  longlong lVar1;
  longlong lVar2;
  int iVar3;
  longlong *plVar4;
  ushort uVar5;
  longlong *plVar6;
  longlong *plVar7;
  
  lVar1 = *param_1;
  lVar2 = param_1[1];
  *(undefined1 *)(lVar2 + 0x23) = 0;
  if ((char)param_1[2] == '\0') goto LAB_14002cc44;
  if (1 < *(int *)(lVar1 + 0xdc)) {
    if (*(longlong **)(lVar2 + 0x80) == param_1) {
      *(undefined8 *)(lVar2 + 0x80) = 0;
      *(byte *)(lVar2 + 0x28) = *(byte *)(lVar2 + 0x28) & 0x3f;
      for (lVar1 = *(longlong *)(lVar2 + 0x78); lVar1 != 0; lVar1 = *(longlong *)(lVar1 + 0x10)) {
        *(undefined1 *)(lVar1 + 0xc) = 1;
      }
    }
    *(undefined1 *)(param_1 + 2) = 1;
    return;
  }
  if (*(longlong **)(lVar2 + 0x78) != (longlong *)0x0) {
    plVar7 = (longlong *)(lVar2 + 0x78);
    plVar6 = *(longlong **)(lVar2 + 0x78);
    do {
      if ((longlong *)*plVar6 == param_1) {
        plVar4 = (longlong *)plVar6[2];
        *plVar7 = (longlong)plVar4;
        if ((int)plVar6[1] != 1) {
          if (DAT_14011ca28 != 0) {
            iVar3 = (*DAT_14011ca60)(plVar6);
            DAT_14011e7a0 = DAT_14011e7a0 - iVar3;
            DAT_14011e7e8 = DAT_14011e7e8 + -1;
          }
          (*DAT_14011ca50)(plVar6);
          goto LAB_14002cb87;
        }
      }
      else {
        plVar7 = plVar6 + 2;
LAB_14002cb87:
        plVar4 = (longlong *)*plVar7;
      }
      plVar6 = plVar4;
    } while (plVar4 != (longlong *)0x0);
  }
  if (*(longlong **)(lVar2 + 0x80) == param_1) {
    *(undefined8 *)(lVar2 + 0x80) = 0;
    iVar3 = *(int *)(lVar2 + 0x3c);
    uVar5 = 0xff3f;
LAB_14002cc34:
    *(ushort *)(lVar2 + 0x28) = *(ushort *)(lVar2 + 0x28) & uVar5;
  }
  else {
    iVar3 = *(int *)(lVar2 + 0x3c);
    if (iVar3 == 2) {
      uVar5 = 0xff7f;
      iVar3 = 2;
      goto LAB_14002cc34;
    }
  }
  *(int *)(lVar2 + 0x3c) = iVar3 + -1;
  if (iVar3 + -1 == 0) {
    *(undefined1 *)(lVar2 + 0x24) = 0;
  }
LAB_14002cc44:
  *(undefined1 *)(param_1 + 2) = 0;
  if ((*(char *)(lVar2 + 0x24) == '\0') && (lVar1 = *(longlong *)(lVar2 + 0x18), lVar1 != 0)) {
    *(undefined8 *)(lVar2 + 0x18) = 0;
    FUN_14002b730(lVar1);
    return;
  }
  return;
}

