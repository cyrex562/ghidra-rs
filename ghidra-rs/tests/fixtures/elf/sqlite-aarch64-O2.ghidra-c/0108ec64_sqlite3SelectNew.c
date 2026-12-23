
undefined1 *
sqlite3SelectNew(long *param_1,long param_2,undefined8 *param_3,undefined8 param_4,
                undefined8 param_5,undefined8 param_6,undefined8 param_7,undefined4 param_8,
                undefined8 param_9)

{
  undefined1 *puVar1;
  undefined1 *puVar2;
  int iVar3;
  undefined1 *puVar4;
  undefined8 *puVar5;
  long lVar6;
  undefined1 auStack_e0 [128];
  
  puVar4 = (undefined1 *)sqlite3DbMallocRawNN(*param_1,0x80);
  puVar1 = auStack_e0;
  if (puVar4 != (undefined1 *)0x0) {
    puVar1 = puVar4;
  }
  if (param_2 == 0) {
    puVar5 = (undefined8 *)sqlite3DbMallocRawNN(*param_1,0x49);
    if (puVar5 != (undefined8 *)0x0) {
      puVar5[8] = 0;
      puVar5[1] = 0;
      *puVar5 = 0;
      puVar5[3] = 0;
      puVar5[2] = 0;
      *(undefined1 *)puVar5 = 0xb3;
      puVar5[5] = 0;
      puVar5[4] = 0;
      puVar5[7] = 0;
      puVar5[6] = 0;
      *(undefined2 *)((long)puVar5 + 0x32) = 0xffff;
      *(undefined1 *)(puVar5 + 9) = 0;
      puVar5[1] = puVar5 + 9;
      *(undefined4 *)(puVar5 + 5) = 1;
    }
    param_2 = sqlite3ExprListAppendNew(*param_1);
  }
  puVar2 = auStack_e0;
  if (puVar4 != (undefined1 *)0x0) {
    puVar2 = puVar4;
  }
  *puVar1 = 0x89;
  *(undefined8 *)(puVar2 + 8) = 0;
  iVar3 = *(int *)((long)param_1 + 0x84);
  *(undefined4 *)(puVar2 + 4) = param_8;
  *(long *)(puVar2 + 0x20) = param_2;
  iVar3 = iVar3 + 1;
  *(undefined2 *)(puVar2 + 2) = 0;
  *(int *)((long)param_1 + 0x84) = iVar3;
  *(int *)(puVar2 + 0x10) = iVar3;
  *(undefined8 *)(puVar2 + 0x14) = 0xffffffffffffffff;
  if (param_3 == (undefined8 *)0x0) {
    if (*param_1 == 0) {
      param_3 = (undefined8 *)sqlite3Malloc(0x78);
    }
    else {
      param_3 = (undefined8 *)sqlite3DbMallocRawNN(*param_1,0x78);
    }
    if (param_3 != (undefined8 *)0x0) {
      param_3[0xe] = 0;
      param_3[3] = 0;
      param_3[2] = 0;
      param_3[5] = 0;
      param_3[4] = 0;
      param_3[7] = 0;
      param_3[6] = 0;
      param_3[9] = 0;
      param_3[8] = 0;
      param_3[0xb] = 0;
      param_3[10] = 0;
      param_3[0xd] = 0;
      param_3[0xc] = 0;
      param_3[1] = 0;
      *param_3 = 0;
    }
  }
  puVar2 = auStack_e0;
  if (puVar4 != (undefined1 *)0x0) {
    puVar2 = puVar4;
  }
  *(undefined8 **)(puVar2 + 0x28) = param_3;
  *(undefined8 *)(puVar2 + 0x30) = param_4;
  *(undefined8 *)(puVar2 + 0x38) = param_5;
  *(undefined8 *)(puVar2 + 0x40) = param_6;
  *(undefined8 *)(puVar2 + 0x58) = 0;
  *(undefined8 *)(puVar2 + 0x50) = 0;
  *(undefined8 *)(puVar2 + 0x70) = 0;
  *(undefined8 *)(puVar2 + 0x68) = 0;
  lVar6 = *param_1;
  *(undefined8 *)(puVar2 + 0x60) = param_9;
  *(undefined8 *)(puVar2 + 0x78) = 0;
  *(undefined8 *)(puVar2 + 0x48) = param_7;
  if (*(char *)(lVar6 + 99) != '\0') {
    clearSelect(lVar6,puVar1,puVar1 != auStack_e0);
    puVar4 = (undefined1 *)0x0;
  }
  return puVar4;
}

