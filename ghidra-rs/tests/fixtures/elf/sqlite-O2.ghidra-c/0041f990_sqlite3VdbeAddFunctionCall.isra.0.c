
void sqlite3VdbeAddFunctionCall_isra_0
               (undefined8 *param_1,undefined4 param_2,undefined4 param_3,undefined4 param_4,
               int param_5,long param_6,int param_7)

{
  long lVar1;
  long lVar2;
  int iVar3;
  undefined8 *puVar4;
  long lVar5;
  char cVar6;
  
  lVar1 = param_1[2];
  puVar4 = (undefined8 *)sqlite3DbMallocRawNN(*param_1,(long)(param_5 * 8 + 0x30));
  if (puVar4 == (undefined8 *)0x0) {
    if ((*(byte *)(param_6 + 4) & 0x10) != 0) {
      sqlite3DbFreeNN(*param_1,param_6);
      return;
    }
  }
  else {
    *(char *)((long)puVar4 + 0x29) = (char)param_5;
    puVar4[3] = 0;
    *puVar4 = 0;
    puVar4[1] = param_6;
    iVar3 = *(int *)(lVar1 + 0x98);
    cVar6 = (param_7 == 0) + '@';
    *(undefined4 *)((long)puVar4 + 0x24) = 0;
    *(int *)(puVar4 + 4) = iVar3;
    if (iVar3 < *(int *)(lVar1 + 0x9c)) {
      *(int *)(lVar1 + 0x98) = iVar3 + 1;
      lVar5 = (long)iVar3;
      lVar2 = *(long *)(lVar1 + 0x90);
      *(char *)(lVar2 + lVar5 * 0x18) = cVar6;
      *(undefined2 *)(lVar2 + 2 + lVar5 * 0x18) = 0;
      *(undefined4 *)(lVar2 + 4 + lVar5 * 0x18) = param_2;
      *(undefined4 *)(lVar2 + 8 + lVar5 * 0x18) = param_3;
      *(undefined4 *)(lVar2 + 0xc + lVar5 * 0x18) = param_4;
      *(undefined8 *)(lVar2 + 0x10 + lVar5 * 0x18) = 0;
      *(undefined1 *)(lVar2 + 1 + lVar5 * 0x18) = 0;
    }
    else {
      iVar3 = growOp3(lVar1,cVar6,param_2,param_3,param_4);
    }
    sqlite3VdbeChangeP4(lVar1,iVar3,puVar4,0xfffffff0);
    if (0 < *(int *)(lVar1 + 0x98)) {
      *(ushort *)(*(long *)(lVar1 + 0x90) + ((long)*(int *)(lVar1 + 0x98) * 3 + -3) * 8 + 2) =
           (ushort)param_7 & 0x2e;
    }
  }
  return;
}

