
void fixDistinctOpenEph(long param_1,int param_2,undefined4 param_3,int param_4)

{
  undefined2 *puVar1;
  long *plVar2;
  undefined1 *puVar3;
  long lVar4;
  int iVar5;
  long lVar6;
  
  if ((*(int *)(param_1 + 0x30) != 0) || (1 < param_2 - 1U)) {
    return;
  }
  plVar2 = *(long **)(param_1 + 0x10);
  iVar5 = param_4 + 1;
  lVar4 = *plVar2;
  if (*(char *)(lVar4 + 99) == '\0') {
    puVar1 = (undefined2 *)(plVar2[0x12] + (long)param_4 * 0x18);
    freeP4(lVar4,(int)*(char *)((long)puVar1 + 1),*(undefined8 *)(puVar1 + 8));
    lVar6 = (long)iVar5;
    *puVar1 = 0xb3;
    lVar4 = *plVar2;
    *(undefined8 *)(puVar1 + 8) = 0;
    if (param_4 < -1) {
      if (*(char *)(lVar4 + 99) != '\0') goto LAB_0041fca5;
      iVar5 = (int)plVar2[0x13] + -1;
    }
    else if (*(char *)(lVar4 + 99) != '\0') goto LAB_0041fc90;
    if (*(char *)(plVar2[0x12] + (long)iVar5 * 0x18) == -0x4c) {
      puVar1 = (undefined2 *)(plVar2[0x12] + lVar6 * 0x18);
      freeP4(lVar4,(int)*(char *)((long)puVar1 + 1),*(undefined8 *)(puVar1 + 8));
      *(undefined8 *)(puVar1 + 8) = 0;
      *puVar1 = 0xb3;
    }
LAB_0041fc90:
    if (param_2 != 2) {
      return;
    }
    lVar4 = *plVar2;
    if (-1 < param_4) goto LAB_0041fcb4;
  }
  else {
    if (-1 < iVar5) goto LAB_0041fc90;
LAB_0041fca5:
    if (param_2 != 2) {
      return;
    }
  }
  param_4 = (int)plVar2[0x13] + -1;
LAB_0041fcb4:
  puVar3 = &dummy_68;
  if (*(char *)(lVar4 + 99) == '\0') {
    puVar3 = (undefined1 *)(plVar2[0x12] + (long)param_4 * 0x18);
  }
  *puVar3 = 0x49;
  *(ulong *)(puVar3 + 4) = CONCAT44(param_3,1);
  return;
}

