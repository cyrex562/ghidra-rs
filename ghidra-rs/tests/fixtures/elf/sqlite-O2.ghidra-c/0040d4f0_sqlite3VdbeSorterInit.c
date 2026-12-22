
undefined8 sqlite3VdbeSorterInit(long param_1,int param_2,long param_3)

{
  ushort uVar1;
  int iVar2;
  void *__src;
  undefined8 *puVar3;
  int *piVar4;
  undefined8 uVar5;
  long lVar6;
  int iVar7;
  
  uVar1 = *(ushort *)(*(long *)(param_3 + 0x38) + 6);
  piVar4 = (int *)sqlite3DbMallocZero(param_1,(ulong)uVar1 * 8 + 0xe8);
  *(int **)(param_3 + 0x30) = piVar4;
  if (piVar4 == (int *)0x0) {
    return 7;
  }
  __src = *(void **)(param_3 + 0x38);
  puVar3 = *(undefined8 **)(*(long *)(param_1 + 0x20) + 8);
  *(int **)(piVar4 + 10) = piVar4 + 0x32;
  memcpy(piVar4 + 0x32,__src,(ulong)((uint)uVar1 * 8 + 0x20));
  piVar4[0x36] = 0;
  piVar4[0x37] = 0;
  if (param_2 != 0) {
    *(short *)((long)piVar4 + 0xce) = (short)param_2;
  }
  lVar6 = puVar3[1];
  iVar2 = *(int *)(lVar6 + 0x34);
  *(undefined8 *)(lVar6 + 8) = *puVar3;
  *(undefined1 *)((long)piVar4 + 0x5b) = 1;
  piVar4[3] = iVar2;
  *(undefined2 *)((long)piVar4 + 0x59) = 0xff00;
  *(long *)(piVar4 + 8) = param_1;
  *(int **)(piVar4 + 0x1c) = piVar4;
  if (*(char *)(param_1 + 0x62) != '\x02') {
    iVar7 = DAT_004d92b0 * iVar2;
    lVar6 = (long)*(int *)(*(long *)(*(long *)(param_1 + 0x20) + 0x18) + 0x74);
    *piVar4 = iVar7;
    if (lVar6 < 0) {
      lVar6 = lVar6 * -0x400;
    }
    else {
      lVar6 = iVar2 * lVar6;
    }
    if (0x20000000 < lVar6) {
      lVar6 = 0x20000000;
    }
    if (iVar7 < (int)lVar6) {
      iVar7 = (int)lVar6;
    }
    piVar4[1] = iVar7;
    if (DAT_004d9168 == '\0') {
      piVar4[0x15] = iVar2;
      lVar6 = sqlite3Malloc();
      *(long *)(piVar4 + 0x10) = lVar6;
      if (lVar6 == 0) {
        uVar5 = 7;
        goto LAB_0040d5e5;
      }
    }
  }
  uVar5 = 0;
LAB_0040d5e5:
  if ((*(ushort *)(piVar4 + 0x34) < 0xd) &&
     (((*(long *)(piVar4 + 0x3a) == 0 || (*(long *)(piVar4 + 0x3a) == *(long *)(param_1 + 0x10))) &&
      ((**(byte **)(piVar4 + 0x38) & 2) == 0)))) {
    *(undefined1 *)(piVar4 + 0x17) = 3;
  }
  return uVar5;
}

