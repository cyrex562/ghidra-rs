
byte * exprINAffinity(long *param_1,long param_2)

{
  char cVar1;
  bool bVar2;
  byte bVar3;
  byte bVar4;
  byte *pbVar5;
  char *pcVar6;
  char cVar7;
  char *pcVar8;
  byte *pbVar9;
  char *pcVar10;
  uint uVar11;
  long lVar12;
  ulong uVar13;
  long lVar14;
  
  pcVar10 = *(char **)(param_2 + 0x10);
  cVar1 = *pcVar10;
  if (cVar1 == -0x51) {
    cVar1 = pcVar10[2];
  }
  pcVar8 = pcVar10;
  if (cVar1 != -0x50) {
    if (cVar1 != -0x77) {
      uVar11 = 1;
      bVar3 = *(byte *)(param_2 + 5);
      goto joined_r0x010a7378;
    }
    pcVar8 = *(char **)(pcVar10 + 0x20);
  }
  uVar11 = **(uint **)(pcVar8 + 0x20);
  bVar3 = *(byte *)(param_2 + 5);
joined_r0x010a7378:
  if ((bVar3 >> 3 & 1) == 0) {
    lVar12 = 0;
  }
  else {
    lVar12 = *(long *)(param_2 + 0x20);
  }
  if (*param_1 == 0) {
    pbVar5 = (byte *)sqlite3Malloc((long)(int)(uVar11 + 1));
  }
  else {
    pbVar5 = (byte *)sqlite3DbMallocRawNN();
  }
  if (pbVar5 != (byte *)0x0) {
    if (0 < (int)uVar11) {
      uVar13 = (ulong)uVar11;
      lVar14 = 8;
      pbVar9 = pbVar5;
      do {
        cVar1 = *pcVar10;
        cVar7 = cVar1;
        if (cVar1 == -0x51) {
          cVar7 = pcVar10[2];
        }
        pcVar8 = pcVar10;
        pcVar6 = pcVar10;
        if (cVar7 == -0x50) {
LAB_010a7434:
          if (1 < **(int **)(pcVar8 + 0x20)) {
            if ((cVar1 == -0x77) || (pcVar8 = pcVar10, pcVar10[2] == -0x77)) {
              pcVar8 = *(char **)(pcVar10 + 0x20);
            }
            pcVar6 = *(char **)(*(long *)(pcVar8 + 0x20) + lVar14);
          }
        }
        else if (cVar7 == -0x77) {
          pcVar8 = *(char **)(pcVar10 + 0x20);
          goto LAB_010a7434;
        }
        bVar3 = sqlite3ExprAffinity(pcVar6);
        if (lVar12 != 0) {
          bVar4 = sqlite3ExprAffinity(*(undefined8 *)(*(long *)(lVar12 + 0x20) + lVar14));
          if ((bVar3 < 0x41) || (bVar4 < 0x41)) {
            if (0x40 < bVar4) {
              bVar3 = bVar4;
            }
            bVar3 = bVar3 | 0x40;
          }
          else {
            bVar2 = bVar3 < 0x43;
            bVar3 = 0x43;
            if (bVar4 < 0x43 && bVar2) {
              bVar3 = 0x41;
            }
          }
        }
        uVar13 = uVar13 - 1;
        lVar14 = lVar14 + 0x18;
        *pbVar9 = bVar3;
        pbVar9 = pbVar9 + 1;
      } while (uVar13 != 0);
    }
    pbVar5[(int)uVar11] = 0;
  }
  return pbVar5;
}

