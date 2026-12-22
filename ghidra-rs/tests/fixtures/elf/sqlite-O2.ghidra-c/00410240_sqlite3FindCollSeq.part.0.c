
undefined8 * sqlite3FindCollSeq_part_0(long param_1,uint param_2,char *param_3,int param_4)

{
  undefined8 *__dest;
  long lVar1;
  size_t sVar2;
  ulong uVar3;
  undefined8 *puVar4;
  void *pvVar5;
  
  lVar1 = findElementWithHash(param_1 + 0x260,param_3,0);
  puVar4 = *(undefined8 **)(lVar1 + 0x10);
  if (puVar4 != (undefined8 *)0x0) {
LAB_004102ed:
    return puVar4 + (ulong)(param_2 & 0xff) * 5 + -5;
  }
  if (param_4 != 0) {
    if (param_3 == (char *)0x0) {
      lVar1 = 0x79;
      sVar2 = 1;
    }
    else {
      sVar2 = strlen(param_3);
      uVar3 = (ulong)((uint)sVar2 & 0x3fffffff);
      sVar2 = uVar3 + 1;
      lVar1 = uVar3 + 0x79;
    }
    puVar4 = (undefined8 *)sqlite3DbMallocZero(param_1,lVar1);
    if (puVar4 != (undefined8 *)0x0) {
      __dest = puVar4 + 0xf;
      *(undefined1 *)(puVar4 + 1) = 1;
      *puVar4 = __dest;
      puVar4[5] = __dest;
      puVar4[10] = __dest;
      *(undefined1 *)(puVar4 + 6) = 2;
      *(undefined1 *)(puVar4 + 0xb) = 3;
      pvVar5 = memcpy(__dest,param_3,sVar2);
      lVar1 = sqlite3HashInsert(param_1 + 0x260,pvVar5,puVar4);
      if (lVar1 == 0) goto LAB_004102ed;
      sqlite3OomFault(param_1,lVar1);
      sqlite3DbFreeNN();
    }
  }
  return (undefined8 *)0x0;
}

