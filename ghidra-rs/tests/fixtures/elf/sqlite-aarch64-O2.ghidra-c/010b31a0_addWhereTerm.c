
void addWhereTerm(undefined8 *param_1,long param_2,int param_3,uint param_4,int param_5,uint param_6
                 ,int param_7,undefined8 *param_8)

{
  undefined4 uVar1;
  short sVar2;
  undefined8 *puVar3;
  undefined8 *puVar4;
  long lVar5;
  long lVar6;
  ulong uVar7;
  undefined8 uVar8;
  
  uVar8 = *param_1;
  puVar3 = (undefined8 *)sqlite3DbMallocRawNN(uVar8,0x48);
  if (puVar3 != (undefined8 *)0x0) {
    puVar3[8] = 0;
    lVar5 = param_2 + (long)param_3 * 0x70;
    puVar3[1] = 0;
    *puVar3 = 0;
    puVar3[3] = 0;
    puVar3[2] = 0;
    puVar3[5] = 0;
    puVar3[4] = 0;
    puVar3[7] = 0;
    puVar3[6] = 0;
    lVar6 = *(long *)(lVar5 + 0x28);
    *(undefined1 *)puVar3 = 0xa6;
    *(undefined2 *)((long)puVar3 + 0x32) = 0xffff;
    puVar3[8] = lVar6;
    sVar2 = *(short *)(lVar6 + 0x34);
    uVar1 = *(undefined4 *)(lVar5 + 0x48);
    *(undefined4 *)(puVar3 + 5) = 1;
    *(undefined4 *)((long)puVar3 + 0x2c) = uVar1;
    if (param_4 == (int)sVar2) {
      *(undefined2 *)(puVar3 + 6) = 0xffff;
    }
    else {
      *(short *)(puVar3 + 6) = (short)param_4;
      if (((*(byte *)(lVar6 + 0x30) & 0x60) == 0) ||
         ((*(ushort *)(*(long *)(lVar6 + 8) + (long)(int)param_4 * 0x10 + 0xe) & 0x60) == 0)) {
        if (0x3e < (int)param_4) {
          param_4 = 0x3f;
        }
        uVar7 = *(ulong *)(lVar5 + 0x60) | 1L << ((ulong)param_4 & 0x3f);
      }
      else {
        uVar7 = 0xffffffffffffffff;
        if (*(short *)(lVar6 + 0x36) < 0x40) {
          uVar7 = ~(-1L << ((long)*(short *)(lVar6 + 0x36) & 0x3fU));
        }
      }
      *(ulong *)(lVar5 + 0x60) = uVar7;
    }
  }
  puVar4 = (undefined8 *)sqlite3DbMallocRawNN(uVar8,0x48);
  if (puVar4 != (undefined8 *)0x0) {
    puVar4[8] = 0;
    param_2 = param_2 + (long)param_5 * 0x70;
    puVar4[1] = 0;
    *puVar4 = 0;
    puVar4[3] = 0;
    puVar4[2] = 0;
    puVar4[5] = 0;
    puVar4[4] = 0;
    puVar4[7] = 0;
    puVar4[6] = 0;
    lVar5 = *(long *)(param_2 + 0x28);
    *(undefined1 *)puVar4 = 0xa6;
    *(undefined2 *)((long)puVar4 + 0x32) = 0xffff;
    puVar4[8] = lVar5;
    sVar2 = *(short *)(lVar5 + 0x34);
    uVar1 = *(undefined4 *)(param_2 + 0x48);
    *(undefined4 *)(puVar4 + 5) = 1;
    *(undefined4 *)((long)puVar4 + 0x2c) = uVar1;
    if (param_6 == (int)sVar2) {
      *(undefined2 *)(puVar4 + 6) = 0xffff;
    }
    else {
      *(short *)(puVar4 + 6) = (short)param_6;
      if (((*(byte *)(lVar5 + 0x30) & 0x60) == 0) ||
         ((*(ushort *)(*(long *)(lVar5 + 8) + (long)(int)param_6 * 0x10 + 0xe) & 0x60) == 0)) {
        if (0x3e < (int)param_6) {
          param_6 = 0x3f;
        }
        uVar7 = *(ulong *)(param_2 + 0x60) | 1L << ((ulong)param_6 & 0x3f);
      }
      else {
        uVar7 = 0xffffffffffffffff;
        if (*(short *)(lVar5 + 0x36) < 0x40) {
          uVar7 = ~(-1L << ((long)*(short *)(lVar5 + 0x36) & 0x3fU));
        }
      }
      *(ulong *)(param_2 + 0x60) = uVar7;
    }
  }
  lVar5 = sqlite3PExpr(param_1,0x35,puVar3,puVar4);
  if ((param_7 != 0) && (lVar5 != 0)) {
    *(undefined4 *)(lVar5 + 0x34) = *(undefined4 *)((long)puVar4 + 0x2c);
    *(uint *)(lVar5 + 4) = *(uint *)(lVar5 + 4) | 1;
  }
  uVar8 = sqlite3ExprAnd(param_1,*param_8);
  *param_8 = uVar8;
  return;
}

