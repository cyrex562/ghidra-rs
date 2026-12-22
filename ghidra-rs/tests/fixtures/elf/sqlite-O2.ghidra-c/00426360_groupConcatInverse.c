
void groupConcatInverse(long param_1,undefined8 param_2,long *param_3)

{
  int iVar1;
  int iVar2;
  int *__dest;
  int iVar3;
  long lVar4;
  uint uVar5;
  long lVar6;
  
  if (aType_70[*(ushort *)(*param_3 + 8) & 0x3f] == '\x05') {
    return;
  }
  if ((*(byte *)(*(long *)(param_1 + 0x10) + 9) & 0x20) == 0) {
    lVar4 = createAggContext(param_1,0x30);
  }
  else {
    lVar4 = *(long *)(*(long *)(param_1 + 0x10) + 0x10);
  }
  if (lVar4 != 0) {
    lVar6 = *param_3;
    if ((lVar6 != 0) &&
       ((((~*(ushort *)(lVar6 + 8) & 0x202) != 0 || (*(char *)(lVar6 + 10) != '\x01')) &&
        ((*(ushort *)(lVar6 + 8) & 1) == 0)))) {
      valueToText(lVar6,1);
      lVar6 = *param_3;
    }
    iVar3 = sqlite3ValueBytes(lVar6,1);
    __dest = *(int **)(lVar4 + 0x28);
    iVar2 = *(int *)(lVar4 + 0x20);
    iVar1 = iVar2 + -1;
    *(int *)(lVar4 + 0x20) = iVar1;
    if (__dest == (int *)0x0) {
      iVar3 = iVar3 + *(int *)(lVar4 + 0x24);
    }
    else if (0 < iVar1) {
      iVar3 = iVar3 + *__dest;
      memmove(__dest,__dest + 1,(long)(iVar2 + -2) << 2);
    }
    if (iVar3 < *(int *)(lVar4 + 0x18)) {
      uVar5 = *(int *)(lVar4 + 0x18) - iVar3;
      *(uint *)(lVar4 + 0x18) = uVar5;
      memmove(*(void **)(lVar4 + 8),(void *)((long)iVar3 + (long)*(void **)(lVar4 + 8)),(ulong)uVar5
             );
      if (*(int *)(lVar4 + 0x18) != 0) {
        return;
      }
    }
    else {
      *(undefined4 *)(lVar4 + 0x18) = 0;
    }
    *(undefined4 *)(lVar4 + 0x14) = 0;
    sqlite3_free(*(undefined8 *)(lVar4 + 0x28));
    *(undefined8 *)(lVar4 + 0x28) = 0;
  }
  return;
}

