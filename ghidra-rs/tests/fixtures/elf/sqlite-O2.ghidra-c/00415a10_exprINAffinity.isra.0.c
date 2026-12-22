
long exprINAffinity_isra_0(long param_1,long param_2)

{
  char cVar1;
  char *pcVar2;
  char cVar3;
  byte bVar4;
  byte bVar5;
  long lVar6;
  long lVar7;
  char *pcVar8;
  long lVar9;
  int iVar10;
  long lVar11;
  
  pcVar2 = *(char **)(param_2 + 0x10);
  cVar3 = *pcVar2;
  if (cVar3 == -0x51) {
    cVar3 = pcVar2[2];
  }
  if (cVar3 == -0x50) {
    iVar10 = **(int **)(pcVar2 + 0x20);
    lVar7 = (long)(iVar10 + 1);
  }
  else {
    lVar7 = 2;
    iVar10 = 1;
    if (cVar3 == -0x77) {
      iVar10 = **(int **)(*(long *)(pcVar2 + 0x20) + 0x20);
      lVar7 = (long)(iVar10 + 1);
    }
  }
  lVar9 = 0;
  if ((*(byte *)(param_2 + 5) & 8) != 0) {
    lVar9 = *(long *)(param_2 + 0x20);
  }
  if (param_1 == 0) {
    lVar7 = sqlite3Malloc();
  }
  else {
    lVar7 = sqlite3DbMallocRawNN(param_1,lVar7);
  }
  if (lVar7 != 0) {
    lVar6 = (long)iVar10;
    lVar11 = 0;
    if (0 < iVar10) {
LAB_00415afd:
      do {
        cVar3 = *pcVar2;
        iVar10 = (int)lVar11;
        cVar1 = cVar3;
        if (cVar3 == -0x51) {
          cVar1 = pcVar2[2];
        }
        pcVar8 = pcVar2;
        if (cVar1 == -0x50) {
          if (1 < **(int **)(pcVar2 + 0x20)) goto LAB_00415b2c;
        }
        else if ((cVar1 == -0x77) && (1 < **(int **)(*(long *)(pcVar2 + 0x20) + 0x20))) {
LAB_00415b2c:
          if ((pcVar2[2] == -0x77) || (cVar3 == -0x77)) {
            pcVar8 = *(char **)(*(long *)(*(long *)(pcVar2 + 0x20) + 0x20) + (long)iVar10 * 0x18 + 8
                               );
          }
          else {
            pcVar8 = *(char **)(*(long *)(pcVar2 + 0x20) + 8 + (long)iVar10 * 0x18);
          }
        }
        bVar4 = sqlite3ExprAffinity(pcVar8);
        if (lVar9 == 0) {
LAB_00415ae9:
          *(byte *)(lVar7 + lVar11) = bVar4;
          lVar11 = lVar11 + 1;
          if (lVar11 == lVar6) break;
          goto LAB_00415afd;
        }
        bVar5 = sqlite3ExprAffinity(*(undefined8 *)
                                     (*(long *)(lVar9 + 0x20) + (long)iVar10 * 0x18 + 8));
        if (('@' < (char)bVar5) && ('@' < (char)bVar4)) {
          if (((char)bVar5 < 'C') && ((char)bVar4 < 'C')) {
            bVar4 = 0x41;
          }
          else {
            bVar4 = 0x43;
          }
          goto LAB_00415ae9;
        }
        bVar4 = bVar4 | 0x40;
        if ('@' < (char)bVar5) {
          bVar4 = bVar5;
        }
        *(byte *)(lVar7 + lVar11) = bVar4;
        lVar11 = lVar11 + 1;
      } while (lVar11 != lVar6);
    }
    *(undefined1 *)(lVar7 + lVar6) = 0;
  }
  return lVar7;
}

