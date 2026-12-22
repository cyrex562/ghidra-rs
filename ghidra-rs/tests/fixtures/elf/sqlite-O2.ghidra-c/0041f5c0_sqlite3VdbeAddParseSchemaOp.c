
void sqlite3VdbeAddParseSchemaOp(long *param_1,uint param_2,undefined8 param_3,undefined2 param_4)

{
  int iVar1;
  long lVar2;
  long lVar3;
  uint uVar4;
  uint uVar5;
  
  iVar1 = (int)param_1[0x13];
  if (iVar1 < *(int *)((long)param_1 + 0x9c)) {
    *(int *)(param_1 + 0x13) = iVar1 + 1;
    lVar2 = (long)iVar1;
    lVar3 = param_1[0x12];
    *(undefined4 *)(lVar3 + 0xc + lVar2 * 0x18) = 0;
    *(undefined8 *)(lVar3 + 0x10 + lVar2 * 0x18) = 0;
    *(undefined4 *)(lVar3 + lVar2 * 0x18) = 0x93;
    *(ulong *)(lVar3 + 4 + lVar2 * 0x18) = (ulong)param_2;
  }
  else {
    iVar1 = growOp3(param_1,0x93,(ulong)param_2,0,0);
  }
  sqlite3VdbeChangeP4(param_1,iVar1,param_3);
  if (0 < (int)param_1[0x13]) {
    *(undefined2 *)(param_1[0x12] + ((long)(int)param_1[0x13] * 3 + -3) * 8 + 2) = param_4;
  }
  iVar1 = *(int *)(*param_1 + 0x28);
  if (0 < iVar1) {
    uVar5 = *(uint *)(param_1 + 0x1a);
    lVar3 = 0;
    do {
      uVar4 = 1 << ((byte)lVar3 & 0x1f);
      uVar5 = uVar5 | uVar4;
      if ((lVar3 != 1) &&
         (*(char *)(*(long *)(lVar3 * 0x20 + *(long *)(*param_1 + 0x20) + 8) + 0x11) != '\0')) {
        *(uint *)((long)param_1 + 0xd4) = *(uint *)((long)param_1 + 0xd4) | uVar4;
      }
      lVar3 = lVar3 + 1;
    } while (lVar3 != iVar1);
    *(uint *)(param_1 + 0x1a) = uVar5;
  }
  lVar3 = *(long *)(param_1[3] + 0xa0);
  if (lVar3 == 0) {
    lVar3 = param_1[3];
  }
  *(undefined1 *)(lVar3 + 0x21) = 1;
  return;
}

