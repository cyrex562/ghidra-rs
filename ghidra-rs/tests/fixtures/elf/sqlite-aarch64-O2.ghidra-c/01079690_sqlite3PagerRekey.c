
void sqlite3PagerRekey(undefined8 *param_1,undefined4 param_2,undefined2 param_3)

{
  code *pcVar1;
  undefined8 uVar2;
  long *plVar3;
  long lVar4;
  long lVar5;
  
  pcVar1 = DAT_01118638;
  uVar2 = *(undefined8 *)(param_1[3] + 0x40);
  *(undefined2 *)((long)param_1 + 0x34) = param_3;
  (*pcVar1)(uVar2,*param_1,*(undefined4 *)(param_1 + 6),param_2);
  *(undefined4 *)(param_1 + 6) = param_2;
  if (((*(ushort *)((long)param_1 + 0x34) ^ 0xffff) & 10) != 0) {
    return;
  }
  plVar3 = (long *)param_1[3];
  lVar5 = param_1[8];
  if ((undefined8 *)plVar3[2] == param_1) {
    plVar3[2] = lVar5;
  }
  lVar4 = param_1[7];
  if (lVar4 == 0) {
    plVar3[1] = lVar5;
    if (lVar5 != 0) goto LAB_0107971c;
    *(undefined1 *)((long)plVar3 + 0x2d) = 2;
    param_1[7] = 0;
    param_1[8] = 0;
LAB_01079740:
    plVar3[1] = (long)param_1;
    if (*(char *)((long)plVar3 + 0x2c) != '\0') {
      *(undefined1 *)((long)plVar3 + 0x2d) = 1;
    }
  }
  else {
    *(long *)(lVar4 + 0x40) = lVar5;
    if (lVar5 == 0) {
      param_1[8] = 0;
    }
    else {
LAB_0107971c:
      *(long *)(lVar5 + 0x38) = lVar4;
      lVar4 = *plVar3;
      param_1[7] = lVar4;
      param_1[8] = 0;
      if (lVar4 == 0) goto LAB_01079740;
    }
    *(undefined8 **)(lVar4 + 0x40) = param_1;
  }
  *plVar3 = (long)param_1;
  return;
}

