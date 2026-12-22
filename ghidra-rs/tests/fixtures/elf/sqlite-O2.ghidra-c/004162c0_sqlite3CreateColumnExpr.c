
void sqlite3CreateColumnExpr(undefined8 param_1,long param_2,int param_3,int param_4)

{
  ulong *puVar1;
  short sVar2;
  undefined4 uVar3;
  long lVar4;
  undefined1 *puVar5;
  int iVar6;
  long lVar7;
  long lVar8;
  
  puVar5 = (undefined1 *)sqlite3DbMallocRawNN(param_1,0x48);
  if (puVar5 != (undefined1 *)0x0) {
    *puVar5 = 0xa6;
    *(undefined1 (*) [16])(puVar5 + 0x31) = (undefined1  [16])0x0;
    *(undefined1 (*) [16])(puVar5 + 0x21) = (undefined1  [16])0x0;
    *(undefined8 *)(puVar5 + 0x40) = 0;
    lVar7 = (long)param_3 * 0x70 + param_2;
    *(undefined1 (*) [16])(puVar5 + 1) = (undefined1  [16])0x0;
    *(undefined1 (*) [16])(puVar5 + 0x11) = (undefined1  [16])0x0;
    uVar3 = *(undefined4 *)(lVar7 + 0x48);
    *(undefined2 *)(puVar5 + 0x32) = 0xffff;
    lVar4 = *(long *)(lVar7 + 0x28);
    *(undefined4 *)(puVar5 + 0x2c) = uVar3;
    sVar2 = *(short *)(lVar4 + 0x34);
    *(undefined4 *)(puVar5 + 0x28) = 1;
    *(long *)(puVar5 + 0x40) = lVar4;
    if (sVar2 == param_4) {
      *(undefined2 *)(puVar5 + 0x30) = 0xffff;
      return;
    }
    *(short *)(puVar5 + 0x30) = (short)param_4;
    if (((*(byte *)(lVar4 + 0x30) & 0x60) == 0) ||
       ((*(byte *)((long)param_4 * 0x10 + *(long *)(lVar4 + 8) + 0xe) & 0x60) == 0)) {
      iVar6 = 0x3f;
      if (param_4 < 0x40) {
        iVar6 = param_4;
      }
      puVar1 = (ulong *)(param_2 + 0x60 + (long)param_3 * 0x70);
      *puVar1 = *puVar1 | 1L << ((byte)iVar6 & 0x3f);
      return;
    }
    lVar8 = -1;
    if (*(short *)(lVar4 + 0x36) < 0x40) {
      lVar8 = (1L << ((byte)*(short *)(lVar4 + 0x36) & 0x3f)) + -1;
    }
    *(long *)(lVar7 + 0x60) = lVar8;
  }
  return;
}

