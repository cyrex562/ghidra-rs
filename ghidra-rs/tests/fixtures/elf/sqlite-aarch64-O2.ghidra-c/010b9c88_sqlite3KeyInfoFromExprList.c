
undefined4 * sqlite3KeyInfoFromExprList(long *param_1,uint *param_2,uint param_3,int param_4)

{
  int iVar1;
  uint uVar2;
  uint uVar3;
  undefined4 *puVar4;
  long lVar5;
  long lVar6;
  long lVar7;
  usize len;
  
  uVar2 = *param_2;
  lVar7 = *param_1;
  param_4 = param_4 + (uVar2 - param_3);
  iVar1 = param_4 + 1;
  len = (usize)(iVar1 + param_4 * 8);
  puVar4 = (undefined4 *)sqlite3DbMallocRawNN(lVar7,len + 0x28);
  if (puVar4 == (undefined4 *)0x0) {
    if ((*(char *)(lVar7 + 99) == '\0') && (*(char *)(lVar7 + 100) == '\0')) {
      *(undefined1 *)(lVar7 + 99) = 1;
      if (0 < *(int *)(lVar7 + 0xdc)) {
        *(undefined4 *)(lVar7 + 400) = 1;
      }
      *(undefined2 *)(lVar7 + 0x19c) = 0;
      *(int *)(lVar7 + 0x198) = *(int *)(lVar7 + 0x198) + 1;
      if (*(long *)(lVar7 + 0x158) != 0) {
        *(undefined4 *)(*(long *)(lVar7 + 0x158) + 0x18) = 7;
      }
    }
  }
  else {
    *(undefined1 *)(puVar4 + 1) = *(undefined1 *)(lVar7 + 0x60);
    *(short *)((long)puVar4 + 6) = (short)(uVar2 - param_3);
    *(short *)(puVar4 + 2) = (short)iVar1;
    *(long *)(puVar4 + 4) = lVar7;
    *(undefined4 **)(puVar4 + 6) = puVar4 + (long)iVar1 * 2 + 8;
    *puVar4 = 1;
    fastMemset((____u8)(puVar4 + 10),0,len);
    if ((int)param_3 < (int)uVar2) {
      lVar7 = 0;
      param_2 = param_2 + (ulong)param_3 * 6 + 2;
      do {
        lVar5 = sqlite3ExprCollSeq(param_1,*(undefined8 *)param_2);
        if (lVar5 == 0) {
          lVar5 = *(long *)(*param_1 + 0x10);
        }
        lVar6 = *(long *)(puVar4 + 6);
        uVar3 = param_2[4];
        param_2 = param_2 + 6;
        *(long *)(puVar4 + lVar7 * 2 + 8) = lVar5;
        *(char *)(lVar6 + lVar7) = (char)uVar3;
        lVar7 = lVar7 + 1;
      } while ((ulong)uVar2 - (ulong)param_3 != lVar7);
    }
  }
  return puVar4;
}

