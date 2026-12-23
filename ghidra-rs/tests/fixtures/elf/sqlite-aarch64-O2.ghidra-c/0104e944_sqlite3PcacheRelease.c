
void sqlite3PcacheRelease(undefined8 *param_1)

{
  ushort uVar1;
  short sVar2;
  long *plVar3;
  undefined8 *puVar4;
  long lVar5;
  undefined8 *puVar6;
  
  plVar3 = (long *)param_1[3];
  lVar5 = plVar3[3];
  sVar2 = *(short *)((long)param_1 + 0x36) + -1;
  *(short *)((long)param_1 + 0x36) = sVar2;
  *(int *)(plVar3 + 3) = (int)lVar5 + -1;
  if (sVar2 != 0) {
    return;
  }
  uVar1 = *(ushort *)((long)param_1 + 0x34);
  if ((uVar1 & 1) != 0) {
    if (*(char *)((long)plVar3 + 0x2c) == '\0') {
      return;
    }
                    /* WARNING: Could not recover jumptable at 0x0104e9c8. Too many branches */
                    /* WARNING: Treating indirect jump as call */
    (*DAT_01118630)(plVar3[8],*param_1,0);
    return;
  }
  puVar6 = (undefined8 *)param_1[8];
  puVar4 = (undefined8 *)plVar3[2];
  if ((undefined8 *)plVar3[2] == param_1) {
    plVar3[2] = (long)puVar6;
    puVar4 = puVar6;
  }
  lVar5 = param_1[7];
  if (lVar5 == 0) {
    plVar3[1] = (long)puVar6;
    if (puVar6 != (undefined8 *)0x0) goto LAB_0104e9d4;
    *(undefined1 *)((long)plVar3 + 0x2d) = 2;
    param_1[7] = 0;
    param_1[8] = 0;
LAB_0104e9f8:
    plVar3[1] = (long)param_1;
    if (*(char *)((long)plVar3 + 0x2c) != '\0') {
      *(undefined1 *)((long)plVar3 + 0x2d) = 1;
    }
  }
  else {
    *(undefined8 **)(lVar5 + 0x40) = puVar6;
    if (puVar6 == (undefined8 *)0x0) {
      param_1[7] = lVar5;
      param_1[8] = 0;
    }
    else {
LAB_0104e9d4:
      puVar6[7] = lVar5;
      lVar5 = *plVar3;
      param_1[7] = lVar5;
      param_1[8] = 0;
      if (lVar5 == 0) goto LAB_0104e9f8;
    }
    *(undefined8 **)(lVar5 + 0x40) = param_1;
  }
  *plVar3 = (long)param_1;
  if (((uVar1 >> 3 & 1) == 0) && (puVar4 == (undefined8 *)0x0)) {
    plVar3[2] = (long)param_1;
    return;
  }
  return;
}

