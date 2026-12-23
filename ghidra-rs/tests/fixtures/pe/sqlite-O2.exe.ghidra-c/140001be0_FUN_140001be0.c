
void FUN_140001be0(longlong param_1,longlong param_2)

{
  undefined8 *puVar1;
  int iVar2;
  undefined8 *puVar3;
  
  FUN_14002f960(*(longlong **)(param_2 + 0xa0),(uint)*(ushort *)(param_2 + 200) * 2);
  puVar3 = *(undefined8 **)(param_2 + 0x120);
LAB_140001c2b:
  if (puVar3 == (undefined8 *)0x0) goto LAB_140001cdd;
  puVar1 = (undefined8 *)puVar3[5];
  FUN_14002fb40(param_1,(undefined8 *)*puVar3,*(int *)(puVar3 + 1));
  if (param_1 != 0) {
    if (*(longlong *)(param_1 + 0x300) != 0) {
      FUN_14001cf80(param_1,(ulonglong)puVar3);
      puVar3 = puVar1;
      goto LAB_140001c2b;
    }
    if (puVar3 < *(undefined8 **)(param_1 + 0x1f0)) {
      if (puVar3 < *(undefined8 **)(param_1 + 0x1e0)) {
        if (puVar3 < *(undefined8 **)(param_1 + 0x1e8)) goto LAB_140001c80;
        *puVar3 = *(undefined8 *)(param_1 + 0x1c8);
        *(undefined8 **)(param_1 + 0x1c8) = puVar3;
        puVar3 = puVar1;
      }
      else {
        *puVar3 = *(undefined8 *)(param_1 + 0x1d8);
        *(undefined8 **)(param_1 + 0x1d8) = puVar3;
        puVar3 = puVar1;
      }
      goto LAB_140001c2b;
    }
  }
LAB_140001c80:
  if (DAT_14011ca28 != 0) {
    iVar2 = (*DAT_14011ca60)(puVar3);
    DAT_14011e7a0 = DAT_14011e7a0 - iVar2;
    DAT_14011e7e8 = DAT_14011e7e8 + -1;
  }
  (*DAT_14011ca50)(puVar3);
  puVar3 = puVar1;
  goto LAB_140001c2b;
LAB_140001cdd:
  if (*(int *)(param_2 + 0x24) != 0x16bceaa5) {
    FUN_14002f960(*(longlong **)(param_2 + 0x88),(int)*(short *)(param_2 + 0x20));
    puVar3 = *(undefined8 **)(param_2 + 0xb8);
    if (puVar3 != (undefined8 *)0x0) {
      if (param_1 == 0) {
LAB_140001d45:
        if (DAT_14011ca28 != 0) {
          iVar2 = (*DAT_14011ca60)(puVar3);
          DAT_14011e7a0 = DAT_14011e7a0 - iVar2;
          DAT_14011e7e8 = DAT_14011e7e8 + -1;
        }
        (*DAT_14011ca50)(puVar3);
      }
      else if (*(longlong *)(param_1 + 0x300) == 0) {
        if (*(undefined8 **)(param_1 + 0x1f0) <= puVar3) goto LAB_140001d45;
        if (puVar3 < *(undefined8 **)(param_1 + 0x1e0)) {
          if (puVar3 < *(undefined8 **)(param_1 + 0x1e8)) goto LAB_140001d45;
          *puVar3 = *(undefined8 *)(param_1 + 0x1c8);
          *(undefined8 **)(param_1 + 0x1c8) = puVar3;
        }
        else {
          *puVar3 = *(undefined8 *)(param_1 + 0x1d8);
          *(undefined8 **)(param_1 + 0x1d8) = puVar3;
        }
      }
      else {
        FUN_14001cf80(param_1,(ulonglong)puVar3);
      }
    }
    puVar3 = *(undefined8 **)(param_2 + 0x100);
    if (puVar3 != (undefined8 *)0x0) {
      if (param_1 == 0) {
LAB_140001dbc:
        if (DAT_14011ca28 != 0) {
          iVar2 = (*DAT_14011ca60)(puVar3);
          DAT_14011e7a0 = DAT_14011e7a0 - iVar2;
          DAT_14011e7e8 = DAT_14011e7e8 + -1;
        }
        (*DAT_14011ca50)(puVar3);
      }
      else if (*(longlong *)(param_1 + 0x300) == 0) {
        if (*(undefined8 **)(param_1 + 0x1f0) <= puVar3) goto LAB_140001dbc;
        if (puVar3 < *(undefined8 **)(param_1 + 0x1e0)) {
          if (puVar3 < *(undefined8 **)(param_1 + 0x1e8)) goto LAB_140001dbc;
          *puVar3 = *(undefined8 *)(param_1 + 0x1c8);
          *(undefined8 **)(param_1 + 0x1c8) = puVar3;
        }
        else {
          *puVar3 = *(undefined8 *)(param_1 + 0x1d8);
          *(undefined8 **)(param_1 + 0x1d8) = puVar3;
        }
      }
      else {
        FUN_14001cf80(param_1,(ulonglong)puVar3);
      }
    }
  }
  FUN_14002fb40(param_1,*(undefined8 **)(param_2 + 0x90),*(int *)(param_2 + 0x98));
  puVar3 = *(undefined8 **)(param_2 + 0xa0);
  if (puVar3 != (undefined8 *)0x0) {
    if (param_1 == 0) {
LAB_140001e49:
      if (DAT_14011ca28 != 0) {
        iVar2 = (*DAT_14011ca60)(puVar3);
        DAT_14011e7a0 = DAT_14011e7a0 - iVar2;
        DAT_14011e7e8 = DAT_14011e7e8 + -1;
      }
      (*DAT_14011ca50)(puVar3);
    }
    else if (*(longlong *)(param_1 + 0x300) == 0) {
      if (*(undefined8 **)(param_1 + 0x1f0) <= puVar3) goto LAB_140001e49;
      if (puVar3 < *(undefined8 **)(param_1 + 0x1e0)) {
        if (puVar3 < *(undefined8 **)(param_1 + 0x1e8)) goto LAB_140001e49;
        *puVar3 = *(undefined8 *)(param_1 + 0x1c8);
        *(undefined8 **)(param_1 + 0x1c8) = puVar3;
      }
      else {
        *puVar3 = *(undefined8 *)(param_1 + 0x1d8);
        *(undefined8 **)(param_1 + 0x1d8) = puVar3;
      }
    }
    else {
      FUN_14001cf80(param_1,(ulonglong)puVar3);
    }
  }
  puVar3 = *(undefined8 **)(param_2 + 0xf8);
  if (puVar3 == (undefined8 *)0x0) {
    return;
  }
  if (param_1 != 0) {
    if (*(longlong *)(param_1 + 0x300) != 0) {
      FUN_14001cf80(param_1,(ulonglong)puVar3);
      return;
    }
    if (puVar3 < *(undefined8 **)(param_1 + 0x1f0)) {
      if (puVar3 < *(undefined8 **)(param_1 + 0x1e0)) {
        if (puVar3 < *(undefined8 **)(param_1 + 0x1e8)) goto LAB_140001ec8;
        *puVar3 = *(undefined8 *)(param_1 + 0x1c8);
        *(undefined8 **)(param_1 + 0x1c8) = puVar3;
      }
      else {
        *puVar3 = *(undefined8 *)(param_1 + 0x1d8);
        *(undefined8 **)(param_1 + 0x1d8) = puVar3;
      }
      return;
    }
  }
LAB_140001ec8:
  if (DAT_14011ca28 != 0) {
    iVar2 = (*DAT_14011ca60)(puVar3);
    DAT_14011e7a0 = DAT_14011e7a0 - iVar2;
    DAT_14011e7e8 = DAT_14011e7e8 + -1;
  }
                    /* WARNING: Could not recover jumptable at 0x000140001ef8. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  (*DAT_14011ca50)(puVar3);
  return;
}

