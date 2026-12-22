
void minmaxStep(long *param_1,undefined8 param_2,long *param_3)

{
  long lVar1;
  long lVar2;
  int iVar3;
  long lVar4;
  
  lVar1 = *param_3;
  if ((*(byte *)(param_1[2] + 9) & 0x20) == 0) {
    lVar4 = createAggContext(param_1,0x38);
  }
  else {
    lVar4 = *(long *)(param_1[2] + 0x10);
  }
  if (lVar4 == 0) {
    return;
  }
  if (aType_70[*(ushort *)(lVar1 + 8) & 0x3f] == '\x05') {
    if (*(short *)(lVar4 + 8) == 0) {
      return;
    }
LAB_00425ff5:
    *(undefined4 *)((long)param_1 + 0x24) = 0xffffffff;
    *(undefined1 *)(param_1 + 5) = 1;
    return;
  }
  if (*(short *)(lVar4 + 8) == 0) {
    *(undefined8 *)(lVar4 + 0x28) = *(undefined8 *)(*param_1 + 0x28);
  }
  else {
    lVar2 = *(long *)(param_1[1] + 8);
    iVar3 = sqlite3MemCompare(lVar4,lVar1,
                              *(undefined8 *)
                               (*(long *)(param_1[3] + 0x90) + ((long)(int)param_1[4] * 3 + -3) * 8
                               + 0x10));
    if (lVar2 != 0) {
      if (iVar3 < 0) goto LAB_00425fdf;
      if (lVar2 != 0) goto LAB_00425ff5;
    }
    if (iVar3 < 1) goto LAB_00425ff5;
  }
LAB_00425fdf:
  sqlite3VdbeMemCopy(lVar4,lVar1);
  return;
}

