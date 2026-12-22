
long sqlite3IndexAffinityStr(undefined8 param_1,long param_2)

{
  short sVar1;
  long lVar2;
  char cVar3;
  undefined1 *puVar4;
  char cVar5;
  int iVar6;
  long lVar7;
  
  if (*(long *)(param_2 + 0x20) != 0) {
    return *(long *)(param_2 + 0x20);
  }
  lVar2 = *(long *)(param_2 + 0x18);
  puVar4 = (undefined1 *)sqlite3Malloc((ulong)*(ushort *)(param_2 + 0x60) + 1);
  *(undefined1 **)(param_2 + 0x20) = puVar4;
  if (puVar4 == (undefined1 *)0x0) {
    sqlite3OomFault(param_1);
    return 0;
  }
  lVar7 = 0;
  if (*(short *)(param_2 + 0x60) != 0) {
    do {
      sVar1 = *(short *)(*(long *)(param_2 + 8) + lVar7 * 2);
      iVar6 = (int)lVar7;
      if (sVar1 < 0) {
        cVar5 = 'C';
        if (sVar1 != -1) {
          cVar3 = sqlite3ExprAffinity(*(undefined8 *)
                                       (*(long *)(param_2 + 0x50) + (long)iVar6 * 0x18 + 8));
          goto LAB_004081cc;
        }
      }
      else {
        cVar3 = *(char *)((long)sVar1 * 0x10 + *(long *)(lVar2 + 8) + 9);
LAB_004081cc:
        cVar5 = 'C';
        if (cVar3 < 'D') {
          cVar5 = cVar3;
        }
        if (cVar3 < 'A') {
          cVar5 = 'A';
        }
      }
      *(char *)(*(long *)(param_2 + 0x20) + lVar7) = cVar5;
      lVar7 = lVar7 + 1;
    } while ((int)lVar7 < (int)(uint)*(ushort *)(param_2 + 0x60));
    puVar4 = (undefined1 *)((long)(iVar6 + 1) + *(long *)(param_2 + 0x20));
  }
  *puVar4 = 0;
  return *(long *)(param_2 + 0x20);
}

