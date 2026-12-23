
ulong whereRangeVectorLen(undefined8 param_1,int param_2,long param_3,uint param_4,long *param_5)

{
  char cVar1;
  short sVar2;
  uint uVar3;
  byte bVar4;
  byte bVar5;
  undefined8 *puVar6;
  byte bVar7;
  uint uVar8;
  char *pcVar9;
  long lVar10;
  byte *pbVar11;
  byte *pbVar12;
  ulong uVar13;
  char *pcVar14;
  ulong uVar15;
  
  pcVar9 = *(char **)(*param_5 + 0x10);
  cVar1 = *pcVar9;
  if (cVar1 == -0x51) {
    cVar1 = pcVar9[2];
  }
  if (cVar1 != -0x50) {
    if (cVar1 != -0x77) {
      uVar8 = 1;
      goto LAB_010cf058;
    }
    pcVar9 = *(char **)(pcVar9 + 0x20);
  }
  uVar8 = **(uint **)(pcVar9 + 0x20);
LAB_010cf058:
  uVar3 = *(ushort *)(param_3 + 0x60) - param_4;
  if ((int)uVar3 <= (int)uVar8) {
    uVar8 = uVar3;
  }
  if ((int)uVar8 < 2) {
    return 1;
  }
  uVar13 = (ulong)param_4;
  uVar15 = 1;
LAB_010cf090:
  lVar10 = *(long *)(*param_5 + 0x18);
  if ((*(byte *)(lVar10 + 5) >> 3 & 1) != 0) {
    lVar10 = *(long *)(lVar10 + 0x20);
  }
  pcVar9 = *(char **)(*(long *)(*(long *)(*param_5 + 0x10) + 0x20) + uVar15 * 0x18 + 8);
  if ((*pcVar9 != -0x5a) || (*(int *)(pcVar9 + 0x2c) != param_2)) goto LAB_010cf248;
  sVar2 = *(short *)(pcVar9 + 0x30);
  if ((sVar2 != *(short *)(*(long *)(param_3 + 8) + (uVar15 + uVar13) * 2)) ||
     (*(char *)(*(long *)(param_3 + 0x38) + uVar15 + uVar13) !=
      *(char *)(*(long *)(param_3 + 0x38) + uVar13))) goto LAB_010cf248;
  pcVar14 = *(char **)(*(long *)(lVar10 + 0x20) + uVar15 * 0x18 + 8);
  bVar4 = sqlite3ExprAffinity(pcVar9);
  bVar5 = sqlite3ExprAffinity(pcVar14);
  if ((bVar4 < 0x41) || (bVar5 < 0x41)) {
    if (0x40 < bVar5) {
      bVar4 = bVar5;
    }
    bVar7 = bVar4 | 0x40;
    if (-1 < sVar2) goto LAB_010cf178;
LAB_010cf198:
    bVar4 = 0x44;
  }
  else {
    bVar7 = 0x43;
    if (bVar5 < 0x43 && bVar4 < 0x43) {
      bVar7 = 0x41;
    }
    if (sVar2 < 0) goto LAB_010cf198;
LAB_010cf178:
    if (*(short *)(*(long *)(param_3 + 0x18) + 0x36) <= sVar2) goto LAB_010cf198;
    bVar4 = *(byte *)(*(long *)(*(long *)(param_3 + 0x18) + 8) + (long)sVar2 * 0x10 + 9);
  }
  if (bVar4 == bVar7) {
    if ((pcVar9[5] & 1U) == 0) {
      if (((pcVar14 == (char *)0x0) || ((pcVar14[5] & 1U) == 0)) &&
         (puVar6 = (undefined8 *)sqlite3ExprCollSeq(param_1,pcVar9), puVar6 != (undefined8 *)0x0))
      goto LAB_010cf1e0;
    }
    else {
      pcVar14 = pcVar9;
    }
    puVar6 = (undefined8 *)sqlite3ExprCollSeq(param_1,pcVar14);
    if (puVar6 != (undefined8 *)0x0) {
LAB_010cf1e0:
      pbVar11 = (byte *)*puVar6;
      pbVar12 = *(byte **)(*(long *)(param_3 + 0x40) + (uVar15 + uVar13) * 8);
      do {
        bVar4 = *pbVar11;
        if (bVar4 == *pbVar12) {
          if (bVar4 == 0) goto code_r0x010cf224;
        }
        else if (sqlite3UpperToLower[bVar4] != sqlite3UpperToLower[*pbVar12]) break;
        pbVar11 = pbVar11 + 1;
        pbVar12 = pbVar12 + 1;
      } while( true );
    }
  }
LAB_010cf248:
  return uVar15 & 0xffffffff;
code_r0x010cf224:
  uVar15 = uVar15 + 1;
  if (uVar15 == uVar8) {
    return (ulong)uVar8;
  }
  goto LAB_010cf090;
}

