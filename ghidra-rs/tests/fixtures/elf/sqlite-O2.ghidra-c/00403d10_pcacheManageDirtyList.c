
void pcacheManageDirtyList(long param_1,ulong param_2)

{
  long *plVar1;
  long lVar2;
  long lVar3;
  
  plVar1 = *(long **)(param_1 + 0x18);
  if ((param_2 & 1) == 0) goto LAB_00403d1a;
  lVar3 = *(long *)(param_1 + 0x40);
  if (param_1 == plVar1[2]) {
    lVar2 = *(long *)(param_1 + 0x38);
    plVar1[2] = lVar3;
    if (lVar2 == 0) goto LAB_00403d9d;
LAB_00403d53:
    *(long *)(lVar2 + 0x40) = lVar3;
    lVar3 = *(long *)(param_1 + 0x40);
    if (lVar3 == 0) {
      *plVar1 = lVar2;
    }
    else {
LAB_00403d60:
      *(long *)(lVar3 + 0x38) = lVar2;
    }
  }
  else {
    lVar2 = *(long *)(param_1 + 0x38);
    if (lVar2 != 0) goto LAB_00403d53;
LAB_00403d9d:
    plVar1[1] = lVar3;
    if (lVar3 != 0) goto LAB_00403d60;
    *plVar1 = 0;
    *(undefined1 *)((long)plVar1 + 0x2d) = 2;
  }
  if ((param_2 & 2) == 0) {
    return;
  }
LAB_00403d1a:
  lVar3 = *plVar1;
  *(undefined8 *)(param_1 + 0x40) = 0;
  *(long *)(param_1 + 0x38) = lVar3;
  if (lVar3 == 0) {
    plVar1[1] = param_1;
    if (*(char *)((long)plVar1 + 0x2c) != '\0') {
      *(undefined1 *)((long)plVar1 + 0x2d) = 1;
    }
  }
  else {
    *(long *)(lVar3 + 0x40) = param_1;
  }
  *plVar1 = param_1;
  if ((plVar1[2] == 0) && ((*(byte *)(param_1 + 0x34) & 8) == 0)) {
    plVar1[2] = param_1;
    return;
  }
  return;
}

